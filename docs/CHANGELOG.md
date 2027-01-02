# Changelog

All notable changes to the P2P-AI IDE. Format: [Keep a Changelog](https://keepachangelog.com), newest first.

## 2027-01-02 - A long used-nonce list no longer stops approvals

### Fixed
- With a few thousand long nonces the saved wait-graph file passed its 512 KiB limit, and every later decision was
  refused for good. The list now has its own 256 KiB limit: expired entries are dropped first, live ones never.

## 2027-01-02 - Wave N12: enforce 900 s lifetime and single-use nonce ledger in `decide_approval` (`NXH-ENT-03`)

### Fixed
- `core/src/wait_dag_live.rs`: `WaitDagSessionStore::decide_approval` now enforces a `900 s` maximum approval card
  lifetime (checking `expires_at_epoch_s - issued_at_epoch_s` when known and remaining lifetime from `now_epoch_s`,
  preserving expiry refusal on approve) and records every decided card's nonce in a bounded (`4_096`), scope-isolated,
  persisted replay ledger so re-attaching the same card/nonce fails closed with `ApprovalReplayed` (across restarts and
  sessions in the same scope). Legacy `sessions.json` files without `issued_at_epoch_s` or `consumed_nonces` remain
  loadable via `#[serde(default)]`. No screen or command attaches approval cards yet, so `NXH-ENT-03` stays open. Run:
  [2027-01-02_153039Z_core_e6e2e60](../HistoryTest/runs/2027-01-02_153039Z_core_e6e2e60/RUN.md).

## 2027-01-02 - Build guides for the open roadmap goals

### Added
- `docs/roadmap/BUILD-GUIDE.md` and `BUILD-GUIDE-ROWS.md`. Documentation only; no roadmap states or totals changed.

## 2027-01-02 - Wave N11: pre-download model-fit picker (PR 111, entry added afterwards)

### Added
- A pre-download picker in the wait-graph panel: whether a model fits in memory, which bus limits it and how much
  disk a split needs.
- `nexus.kv2_span_anchor.v1` SHA-256 span anchor, and a 900 s approval lifetime check with a one-use nonce ledger.
  Only their tests call these two so far; no screen or command uses them.

## 2027-01-02 - Pre-download verdict for a model that fits in memory

### Fixed
- A model that fits in free RAM was reported "blocked, not enough disk" unless twice its size was free, and its speed
  floor was computed from the SSD. It now needs one copy on disk and is limited by RAM bandwidth.

## 2027-01-02 - Mend log conflicts from Source Control (LTX-I1)

### Added
- `CONTRIBUTING.md`: tests fake only at the side-effect boundary; one place logs the full error (LTX-X3).
- **Mend log conflicts** in Source control: after a merge, keeps both sides' new entries of the changelog and security
  log and stages them, without running any script from the folder ([page](features/log-mend.md)).

## 2027-01-02 - Plan copy: letter to the Kairos author corrected (`FQK-2`)

### Changed
- `docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md`: same text as in nexus-engine again. Documentation only.

## 2027-01-02 - Follow-ups from the video references (plan only)

### Added
- [roadmap/VIDEO-REFERENCE-FOLLOW-UPS.md](roadmap/VIDEO-REFERENCE-FOLLOW-UPS.md). No code changed.

## 2026-12-26 - Sheets: corrections after a reading of the code

### Fixed
- **Preview:** a click on a problem opens the sheet the page reads. For a page in a subfolder, a file of the same name in the top
  folder opened instead.
- An open sheet gets at most 50 problem marks, as documented. Before, every bad row made one (CWE-400).
- Files between 4 and 5 MiB without a checker, such as logs, no longer get the mark "not checked: that file is too large".
- A board card says "deleted" about a linked file that is gone. It said "can't be read" in red, although the card could be done.
  The card and the rule for done now ask the same function.
- `scripts/sync_nexus_sheet.py` stops before the first write when the engine checkout lacks files of the copy. Removing them needs
  `--remove` ([sync-nexus-sheet](commands/sync-nexus-sheet.md)).

### Added
- The [user guide](user-guide.md) names sheets, the grid, the preview, file checks and spec changes.

## 2026-12-26 - The check list is named among the files that steer later runs

### Fixed
- When a push or a collect would change `.p2p/checks.json`, the question before it names that file too (the gateway
  guards it like `AGENTS.md`; IDE and VS Code extension).

## 2026-12-26 - Community view shows who taught an adapter (DST-11)

### Added
- Community hub: an opened adapter or model shows which model taught it, how much better the teacher was, what the lesson changed,
  who measured it again and which key signed that. The signed records come from the active gateway's training board
  ([features/community-panel.md](features/community-panel.md#who-taught-an-adapter-dst-11)).

## 2026-12-26 - Community view shows scores and knows collections (CSH-33, CSH-53, NBS-29)

### Added
- Community hub: an opened item shows how good it is: benchmark scores from your scores file for models and adapters (with the
  difference to the base model and the closest models), the replay score for packs, and votes for everything else. Each line says
  whose number it is ([features/community-panel.md](features/community-panel.md)). Runs: [2026-12-26_174647Z_core_6ca8f6e](../HistoryTest/runs/2026-12-26_174647Z_core_6ca8f6e/RUN.md) (core, 685 tests); again after the merge with #71:
  [core](../HistoryTest/runs/2026-12-26_192702Z_core_09216d4/RUN.md), [window](../HistoryTest/runs/2026-12-26_192703Z_app_09216d4/RUN.md);
  and with #73, #77 and #78: [core](../HistoryTest/runs/2026-12-26_205326Z_core_8ba7f87/RUN.md), [window](../HistoryTest/runs/2026-12-26_205327Z_app_8ba7f87/RUN.md); [2026-12-26_174805Z_app_6ca8f6e](../HistoryTest/runs/2026-12-26_174805Z_app_6ca8f6e/RUN.md) (shell, 35 window tests, 333 browser checks, scripts); [2026-12-26_174637Z_community_6ca8f6e](../HistoryTest/runs/2026-12-26_174637Z_community_6ca8f6e/RUN.md) (real `nexus-share` and a real hub: list, vote, read the count).

### Fixed
- Community hub, Publish: since the stricter secret check, a line that was already cleaned (`export DB_PASSWORD=[REDACTED]`) was
  listed once more as "read this yourself". Text right behind a cleaned value is still named.
- Community hub: the kind `collection` (a signed list of community items) can be searched and opened. Like adapters and models it
  opens in NEXUS, which shows what is in it ([features/community-panel.md](features/community-panel.md)).

## 2026-12-26 - The board and the hand-off keep their word

### Fixed
- **Imports:** a spec change that a file calls "built" arrives open in Review instead of Done; nobody had checked its tasks, checks
  or files here. The preview shows the whole card with its linked files, not only the title. A file cannot delete an archived card
  ([project-handoff](features/project-handoff.md)).
- **The assistant can work on cards that exist.** It got titles without ids, so it could only propose new ones
  ([ade-board](features/ade-board.md)).

### Added
- **Checkpoints of NEXUS** (Desktop and `nexus checkpoint`) of the same repository are listed, compared and restored in Source Control,
  marked "from NEXUS". The IDE never removes one ([turn-checkpoints](features/turn-checkpoints.md)).
- **Missions:** when the project's files come back for review, agents in the repository's other worktrees see which files are about to
  change, and with automatic checkpoints on, the state before is kept first ([overlap-reports](features/overlap-reports.md),
  [turn-checkpoints](features/turn-checkpoints.md)).

### Documentation
- The user guide tells about sheets, the grid, the preview, file marks and spec changes.

## 2026-12-26 - Public site: a guide for sheets, the preview and the file checkers

### Added
- Guide "Sheets and file checkers" (`site/content/docs/sheets-and-checkers.page`): write a sheet, use the Grid, read numbers from
  it in a Markdown page, and let the IDE check sheets, JSON and model files. The example was calculated with this
  repository's own sheet reader.

### Changed
- Nine guides and three step-by-step flows follow the sheets, the file checkers and the spec-change cards (OMS-I1 to I4): the
  board with its rule for "done", the hand-off folder, the review of proposed changes, the editor and the assistant's tools. A
  second reader compared them with the source.

## 2026-12-26 - Second list of faults: the VS Code extension, missions, commits and copies

### Added
- **A question before files change that steer later runs.** `P2P-AI.md`, `AGENTS.md` and `.p2p-ai/` tell a project's later missions
  and flows what to do. When the gateway asks, the app and the VS Code extension ask you, for a folder that you send and for
  changes of a mission that you collect ([missions](features/missions.md)).
- A run of a check on the board leaves a signed receipt too, and the board shows which files its copy did not get.

### Fixed
- **Files could be taken for deleted.** A folder with more than 5,000 entries, or more than 8,000 files in all, was looked at only
  in part, and "Send folder to the project" took the rest for deleted. Each file is now looked up on the disk first.
- **VS Code extension:** a hard link could lead the assistant to a hidden file; a saved file lost its Unix permissions; a pipe
  in the folder could block it; a push removed files from the project without asking
  ([vscode-extension](features/vscode-extension.md)).
- **Community packages:** files with hidden names other than those that begin with a dot (`id_rsa`, `server.pem`), and hard links,
  are not taken into a package ([community-panel](features/community-panel.md)).
- **Local sandbox:** a file such as `node_modules/.npmrc` could be read by the run. One file over 512 MiB stopped the whole run
  although it would have been left out ([local-sandbox](features/local-sandbox.md)).
- **Commits of the agent:** the commit is refused when it is not the change or the message that you saw. A change too large to be
  looked through for keys says so ([agent-commits](features/agent-commits.md)). A staged change over 8 MiB can be committed.
- "Take it back" and "Put them back as they were" respect files that another agent has claimed. A file that you deleted yourself is
  not made again.
- "Review changes" names a file that cannot be read here, in place of a change that then failed. The list of files that were not
  brought back stays on the screen.
- A gateway on this computer without a key now also works in the window: its models load and the chat can send.
- The notice about a second window goes away as soon as the other app is closed.
- A settings file in which a name stands twice is refused. `pass: 2` is no longer taken for a password. `unittest` is a known test
  program for the risk mark.
- A test of the core failed on Windows because of a ":" in a folder name; the fault was in the test.
- `minimatch` in the packer of the VS Code extension is raised past a low `npm audit` finding (not shipped).
- Documents that said something else than the code: parts of a change, records, the keys of the Dev-Orchestrator, settings export,
  container runner.

## 2026-12-26 - Sheets in the editor, file checkers, spec-change cards (OMS-I1 to I4)

### Added
- **`.nxs` sheets:** colours, problems marked while you type with a hint, calculated values behind the text, and a **Grid** beside it.
  A grid edit is an edit of the text, so undo and save work as usual.
- **Preview** of Markdown pages, with `{{ }}` places filled from the sheets they name, unsaved numbers included.
- **File checkers** for sheets, JSON and model files. The assistant gets the problems of a file it proposes in the same step, "Changes to
  review" shows them, and a board card with a linked file can't be done until the file is clean
  ([sheets-and-checkers](features/sheets-and-checkers.md)).
- **Spec-change cards** on the board: proposal, change to the specification, tasks and numbered decisions, archived as built or as superseded
  ([ade-board](features/ade-board.md)).
- Spec-change cards and linked files travel in hand-off folders and export files ([develop-parity-contract](features/develop-parity-contract.md)).
- `scripts/sync_nexus_sheet.py` keeps the copy of nexus-engine's sheet reader current ([sync-nexus-sheet](commands/sync-nexus-sheet.md)).

### Changed
- An accepted sheet or JSON file joins the card in Today's focus when there is exactly one and the Agent workspace is on.

## 2026-12-26 - Public site: a guide for the hand-off folder and the stricter secret check

### Added
- Guide [Pass a board to NEXUS Desktop and back](../site/content/docs/hand-off-folder.page), written from the code and the labels of the
  card (FQK-6, 8, 42). It says that no person has yet carried a folder between the two windows and that Windows is not tested.

### Changed
- [Keys and privacy](../site/content/docs/keys-and-privacy.page): the new key forms (Hugging Face, npm, PyPI, Docker, Stripe, Slack addresses,
  `Basic`), and that the board and the project notes refuse a text with a password or key.
- [Agent workspace](../site/content/docs/agent-workspace.page) and the step picture of the board name both ways out of the board.
- The example checker for project notes (`check_notes.py`) finds the new key forms too. Its page says where it is now
  stricter or less exact than the app.
- A second reader compared these texts with the code of both programs. 14 sentences were corrected, for example which of the
  three files the preview shows, that NEXUS does not compare the project, and that a password made of plain letters in the middle
  of a sentence is still saved on the board.
- Built pages and the search follow the documents of this day.

Runs: [2026-12-26_162549Z_site_3969239](../HistoryTest/runs/2026-12-26_162549Z_site_3969239/RUN.md) and, after the corrections, [2026-12-26_163454Z_site_3cf1f65](../HistoryTest/runs/2026-12-26_163454Z_site_3cf1f65/RUN.md)

## 2026-12-26 - Hand the board to NEXUS and take it back, secrets stay out of boards and notes, one window per start (FQK-6, 8, 13, 41, 42)

Drafted on 2026-12-23, then read line by line, corrected and fitted to today's code. Checked on
Linux only; the Windows check is still to do.

### Added
- **Agent workspace > Hand-off folder:** writes the board as a folder of plain files (`<name>.nexus-handoff`) after showing
  every file and what was masked, and opens a folder or export file from NEXUS after showing what is new, different or
  deleted. For a record that differs you pick a version; deletions need a tick
  ([features/project-handoff.md](features/project-handoff.md)). No server, no network. Not yet tried with a real NEXUS
  Desktop.
- **Board record `ade/v2`** and **`develop-export/v2`:** a revision per record, a list of deleted records, and the NEXUS
  fields this board has no column for, which are kept and sent back unchanged. The card shows a state it cannot use, for
  example "in NEXUS: blocked" ([features/develop-parity-contract.md](features/develop-parity-contract.md)).
- **`p2p-ide --version`** and **`p2p-ide --new-window`** ([commands/p2p-ide.md](commands/p2p-ide.md)), and a small file that
  lets NEXUS see whether the IDE runs ([features/single-instance.md](features/single-instance.md)). NEXUS does not read it
  yet.
- `scripts/single_instance_e2e.py`: starts and kills the real program ([page](commands/single-instance-e2e.md)).

### Changed
- **A second start shows the window that is open** instead of opening another. For two windows start the second with
  `--new-window`. Any other option on the command line is refused.
- **A text or command that looks like it holds a password or key is not saved** on the board, and not sent to an outside
  agent; the message says so. In a file from NEXUS it is masked, and the preview names the record. Repository notes refused
  every match already; now a placeholder (`<your-token>`), code (`self.password`) and a plain word such as
  `token: invalid-token` pass. Short passwords, passphrases in quotes and passwords such as `Password123!` are still refused
  ([exact rules](features/transcript-secret-redactor.md#2-how-it-works)).
- "Share with NEXUS Develop" masks known secrets, personal paths, addresses and this computer's names.
- Saved chats, notes and exports recognise more key formats
  ([list](features/transcript-secret-redactor.md#2-how-it-works)).
- Room for boards from NEXUS: 500 checks and 2,000 notes (before 100 and 1,000), longer notes and commands, 16 MiB per board.
  An older version of the IDE refuses a board that this one has saved.

### Fixed
- Two windows that changed one board at the same moment could lose a change; now one waits for the other.
- A board that had grown too large was saved and could not be opened again; now the change is refused.
- The secret scan could take minutes on a very large text made of repeated key beginnings; it is linear now.
- A key that was cut off before its end line, and a key directly behind another match, are masked completely.
- Names such as `task-board-and-agent-workspace` are no longer taken for keys.
- A password typed into a checkpoint label is masked before Git stores it.
- A value of more than 8,192 characters after `password=` was masked only up to that length; now to its end.
- A check that you remove leaves a mark, so an old hand-off cannot bring it back. The titles and standing instructions that
  go to the assistant are masked when a board from before this change holds a key.

- What NEXUS would refuse no longer leaves: hidden direction marks and Unicode line ends go out of the text, and a work folder
  such as `a//b` is refused on the board and corrected in the export. An import checks links, ids, checklists and the other
  fields as strictly as NEXUS does, and a hand-off folder with a file that is not UTF-8 text is refused.
- Two public guides said to start the app a second time for a second window. They now name `--new-window`
  ([two agents](../site/content/tutorials/two-agents-two-worktrees.page), [side by side](../site/content/docs/agents-side-by-side.page)).

### Not built
- The public site has no guide for the hand-off folder yet, and its copies of these documents and its search follow with
  the next full build of the site.
- Memory and plan files in a hand-off from NEXUS are checked and counted, not imported.
- NEXUS and this IDE do not share one file of secret test cases yet; each has its own.

### Tests
Final code, with #70 of main:
- Core: format, clippy, 679 tests passed, 8 more need a real server, node or model: [2026-12-26_151404Z_core_6d81d5c](../HistoryTest/runs/2026-12-26_151404Z_core_6d81d5c/RUN.md)
- The names of the runs end with commits of the working branch, which became one commit on main.

Before the last small change, with #67 of main:
- Core: format, clippy, 678 tests passed, 8 more need a real server, node or model: [2026-12-26_150617Z_core_5a3fa31](../HistoryTest/runs/2026-12-26_150617Z_core_5a3fa31/RUN.md)
  (its RUN.md says 683, a typing error; see its note). The same before one
  test sentence was replaced: [2026-12-26_145724Z_core_1bdfcfe](../HistoryTest/runs/2026-12-26_145724Z_core_1bdfcfe/RUN.md)
- Desktop shell: format, clippy and 5 tests: [2026-12-26_145924Z_shell_1bdfcfe](../HistoryTest/runs/2026-12-26_145924Z_shell_1bdfcfe/RUN.md)
- The real program on a virtual screen, 20 second starts and 20 kills, 16 checks: [2026-12-26_150120Z_shell_1bdfcfe](../HistoryTest/runs/2026-12-26_150120Z_shell_1bdfcfe/RUN.md)
- Window: 32 unit tests, type check, build, 329 checks in the built window: [2026-12-26_150125Z_ui_1bdfcfe](../HistoryTest/runs/2026-12-26_150125Z_ui_1bdfcfe/RUN.md)
- npm audit gate, cargo audit (no known vulnerability; six known warnings about unmaintained or unsound packages below
  Tauri and the keyring), census, website check and its tests, gitleaks over the added lines: [2026-12-26_150839Z_security-scan_5a3fa31](../HistoryTest/runs/2026-12-26_150839Z_security-scan_5a3fa31/RUN.md).
  Two tries before it are marked invalid: cargo-audit was not found ([2026-12-26_150337Z_security-scan_1bdfcfe](../HistoryTest/runs/2026-12-26_150337Z_security-scan_1bdfcfe/RUN.md)), and
  gitleaks stopped on an ordinary test sentence ([2026-12-26_150532Z_security-scan_d596c4c](../HistoryTest/runs/2026-12-26_150532Z_security-scan_d596c4c/RUN.md))

Before the second review:
- Core: format, clippy, 671 tests passed, 8 more need a real server, node or model: [2026-12-26_142524Z_core_957f38e](../HistoryTest/runs/2026-12-26_142524Z_core_957f38e/RUN.md). The run
  before the last rules for hand-off files: [2026-12-26_141625Z_core_22106e7](../HistoryTest/runs/2026-12-26_141625Z_core_22106e7/RUN.md), 670 tests
- Desktop shell: format, clippy and 5 tests: [2026-12-26_141802Z_shell_22106e7](../HistoryTest/runs/2026-12-26_141802Z_shell_22106e7/RUN.md)
- The real program on a virtual screen, 20 second starts and 20 kills, 16 checks: [2026-12-26_141803Z_shell_22106e7](../HistoryTest/runs/2026-12-26_141803Z_shell_22106e7/RUN.md)
- Window: 32 unit tests, type check, build, 328 checks in the built window: [2026-12-26_141823Z_ui_22106e7](../HistoryTest/runs/2026-12-26_141823Z_ui_22106e7/RUN.md)
- npm audit gate, cargo audit (no known vulnerability; six known warnings about unmaintained or unsound packages below
  Tauri and the keyring), census, website check, gitleaks over the added lines: [2026-12-26_142044Z_security-scan_22106e7](../HistoryTest/runs/2026-12-26_142044Z_security-scan_22106e7/RUN.md).
  In the try before it gitleaks was not found; that run is marked invalid: [2026-12-26_142006Z_security-scan_22106e7](../HistoryTest/runs/2026-12-26_142006Z_security-scan_22106e7/RUN.md)

Before that, on this change alone:
- Core, 642 tests: [2026-12-26_134835Z_core_24f10e1](../HistoryTest/runs/2026-12-26_134835Z_core_24f10e1/RUN.md) and
  [2026-12-26_135918Z_core_8f41244](../HistoryTest/runs/2026-12-26_135918Z_core_8f41244/RUN.md); shell: [2026-12-26_135211Z_shell_24f10e1](../HistoryTest/runs/2026-12-26_135211Z_shell_24f10e1/RUN.md)
- The real program: in the first try the script failed while cleaning up, [2026-12-26_135226Z_shell_24f10e1](../HistoryTest/runs/2026-12-26_135226Z_shell_24f10e1/RUN.md);
  then it passed, [2026-12-26_135458Z_shell_9e979ad](../HistoryTest/runs/2026-12-26_135458Z_shell_9e979ad/RUN.md)
- Window: [2026-12-26_135524Z_ui_9e979ad](../HistoryTest/runs/2026-12-26_135524Z_ui_9e979ad/RUN.md); supply chain: [2026-12-26_140417Z_security-scan_36eab10](../HistoryTest/runs/2026-12-26_140417Z_security-scan_36eab10/RUN.md)

## 2026-12-26 - Releases get their files, and test records cannot store a key-like value

### Added
- The test recorder asks `gitleaks`, when it is installed, before it stores a run, and refuses a run with a finding
  ([history-test](commands/history-test.md)).
- [Manual of the release workflow](configuration/release-workflow.md). One PC run of 2026-12-22 is archived.

### Changed
- `release.yml`: one source archive of the core with licence texts, lock file and tests, in place of four equal ones that were
  named after systems. Only the job that attaches files may write; actions are pinned to commits.
- `regenerate-roadmap-once.yml` starts by hand only, with pinned actions.
- `minimatch` 11.0.13 in the packager of the VS Code companion ([SECURITY-LOG.md](SECURITY-LOG.md)).

### Fixed
- A release waited for macOS machines that never started, so `v0.1.0-alpha.3` to `alpha.5` got no files. macOS no longer holds
  a release back.
- The test recorder blanks key-like values, and one very long line can no longer keep it busy for hours.

## 2026-12-26 - Browser check of the public site is gentle with the host

### Changed
- `site/tools/browse.mjs --live` opens one page at a time with a pause of two seconds, and stops after the host of the site refused
  three pages in a row. A refused page is reported as `refused` instead of as three faults of the page
  ([site-browse](commands/site-browse.md)).

## 2026-12-26 - Public site follows the changed program

### Changed
- The guides, tutorials, examples and step pictures were compared with the code after the safety fixes and after the
  protections were connected to the window ([site-pages](features/site-pages.md)). They say what is new for a reader: parts of
  a change, undo, the key check before a commit, the risk mark, the records, the outline, and the questions before text is lost.
- All pictures of the window were taken again. `docs-shots.mjs` now shows the outline, two parts of one change and the whole
  request card, with the texts that the core gives for these files ([docs-screenshots](commands/docs-screenshots.md)).
- Example "Notes for a project": the checker has the editor's present rules for passwords. It gave the same answer as the core
  for 60,000 made-up texts. Example "The core without the window": it reads through `Workspace::guarded`, so a file with a second
  name for a hidden one is left out ([site-example-files](files/site-example-files.md)).
- The label "Workspace licence" in the Missions view no longer shows an internal plan number.

### Fixed
- **Old addresses of the site answered "not found".** The host adds a slash first (`/wiki` becomes `/wiki/`) and only then looks at
  the redirects, which did not allow it. They do now ([site-vercel](configuration/site-vercel.md)). The local test server does the
  same step, and a test follows every old address to a page ([site-tools](commands/site-tools.md)).
- `site/robots.txt` names the site map, so search engines find it. Two new tests check that every address in the site map is a page,
  and that the title and the description of every page are filled in.
- Three documents said less or more than the code: [editor-shell](features/editor-shell.md),
  [mission-snapshot-rollback](features/mission-snapshot-rollback.md), [ide-settings-v1](files/ide-settings-v1.md).

## 2026-12-26 - Finished protections are connected to the window, and smaller faults

### Added
- **Accept parts of a change:** a tick for each part in "Review changes"; the others are dropped. **Take it back** takes accepted
  changes back, one after the other ([per-hunk-accept-undo](features/per-hunk-accept-undo.md)).
- **Check for keys before a commit**, for your commits and for those of the agent. The value is never shown
  ([precommit-secret-scan](features/precommit-secret-scan.md)).
- **Risk mark** with reasons on the card for a command of the assistant ([command-risk-badges](features/command-risk-badges.md)).
- **Records** at the end of the Gateways view: the linked activity log and the signed receipts of the runs (of checks on the board since the next entry above), with the result of checking them
  ([activity-audit-chain](features/activity-audit-chain.md), [signed-execution-receipts](features/signed-execution-receipts.md)).
- **Put a mission's files back** with one button ([mission-snapshot-rollback](features/mission-snapshot-rollback.md)).
- **Outline** of the open file below the file tree ([symbol-outline](features/symbol-outline.md)).
- A notice when the same folder is open in a second window ([workspace-lease](features/workspace-lease.md)).
- The board: remove a check; removing an item or a check takes two clicks. Its titles and your standing instructions now
  go to the assistant with Tools on ([ade-board](features/ade-board.md)).

### Changed
- "Send folder to the project" removed files that only the project had, without a question. Now it lists them, sends nothing,
  and asks. A gateway run never removes files and names those that are only in the project.
- A gateway on this computer (`http://` on loopback, typed in) can be used without a key.
- The import preview shows the address of each gateway. A settings file that uses lists in place of named fields is refused.

### Fixed
- **Stop** works at once, also while the gateway is silent. Before, it waited for the next piece of text, up to 10 minutes.
- The Dev-Orchestrator starts the real gateway program: it now gives it the enrolment token and node key it needs. Tried on Linux.
- `pytest` from the project's own `.venv` works in the Python container.
- A model without tools: the message for error 400 says to turn Tools off. An answer that used all 12 steps says so.
- File types that only an extension knows get their language, also in open tabs; "Failed to fetch" at the start of an extension.
- "END PRIVATE KEY-----" stayed in masked text after a key. Removing a NEXUS Engine entry no longer asks the key store.
- The table of file claims is readable by its owner only, from the moment it is made.
- Texts that said something wrong: the reason why an item cannot be done, the comparison, review notes, the community list,
  the Codex sandbox, and the files that a mission's result left out (all are listed now).

### Not connected
- `startup_integrity`: it needs a list signed with a release key, and there is no release yet. The guide "Parts that are built
  but not used yet" names the 13 parts that are left. Extensions with snippets or icon themes still do nothing.

## 2026-12-26 - Safety faults in the IDE core and window

### Fixed
- The rule that hides secret files from the assistant looked only at the name that was asked for. It now also looks at the
  file that was opened, in every tool, in uploads, in "Explain this folder" and in the copy for a local run.
- Saving a file kept its text but dropped its Unix permissions. They stay now.
- A named pipe in the open folder made search and opening wait for ever. Only regular files are read now.
- Saved chats: passwords under prefixed names, in JSON, in options and in addresses, and short passwords, are masked. Chats
  saved before are not rewritten.
- The request card cut long commands and long tool arguments without saying so. It shows all of it in a box that scrolls,
  writes hidden characters out, and names the Codex sandbox correctly.
- Open folder and the reload for Node extensions ask before they drop unsaved text; closing the window asks in a dialog of
  the operating system. Text typed during a save stays marked unsaved, and one click no longer closes newly edited text
  after an earlier save.
- Reject, Accept and Review are off while an answer comes in. Before, Reject could say it was done and the change came back.
- A permission of the permission list is given only after the person allows it in a dialog of the operating system.
- The import preview names a gateway that brings its own CA certificate, with the certificate's fingerprint.
- A local run on a folder past the size limits is refused, and files that were left out of the copy are named in the result.
- Putting a mission's files back leaves files alone that were changed after the mission, and lists them.

### Changed
- Documents that said more than the program does: symbol outline and workspace lease are not connected to the window yet;
  Node extensions can be installed and run only in the local Node host; the list of MCP-NX tools. The roadmap rows "Blind
  Keychain Env-Var Injection" are open again, because no code does it.

## 2026-12-26 - Public site: the pages follow the changes of 23 and 24 December

### Changed
- Guide "Gateways and chat": how to find the licence of the open folder and, if you want, send only its short name with
  each chat request. "Your keys and what leaves your computer" lists that request.
- Guide "Pages for the owner of a gateway": the start of the gateway program is written for Windows too; nobody has tried
  the view by hand there yet.
- Guide "Parts that are built but not used yet": two new modules, `nexus_workflow` and `startup_perf`, which the app does
  not call yet. All 151 tests of the listed modules pass on Linux
  ([run](../HistoryTest/runs/2026-12-26_125239Z_core_496a72b/RUN.md)).
- `site/tools/ecosystem.mjs`: `unlinkUnlisted` takes the link off repositories that are not on the list of public ones; the
  same file is used on all four NEXUS sites ([files/site-ecosystem.md](files/site-ecosystem.md)).

## 2026-12-22 - Public site: a guide to benchmark scores, and a browser check

### Added
- Site guide `docs/benchmark-scores`: show the scores of models, set a minimum, who checks it, and what it does not do.
- `site/tools/browse.mjs`: opens every page of the site in Chromium, at desktop and at phone size, and reports errors, files
  that do not load, pages wider than the screen, pictures without a description, layout marks left in the text, step
  pictures with a dead button or cut text, and a search, menu or theme button that does nothing. With `--live` it looks at
  the public site. Command page: [commands/site-browse.md](commands/site-browse.md).
- `site/tools/serve.mjs`: shows the built site on this computer only, with the headers and redirects of the public one.

## 2026-12-22 - Ideas plan refreshed: a Windows test installer of the Kairos fork comes first (FQK)

### Changed
- [roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md](roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md): copied again from the
  nexus-engine master. The owner chose to build a Windows test installer in the separate AGPL-3.0 fork first. The
  letter to the author says so; it is ready and not sent. Nothing changes for this IDE. Docs only: no code change.

## 2026-12-22 - LTX concepts plan: faster SD-Turbo and the Windows measurements (copy refreshed)

### Changed
- `docs/roadmap/LTX-CONCEPTS-PLAN.md`: refreshed from the nexus-engine master
  (`55ad1ff85`). Row LTX-E32 is built in nexus-engine as an opt-in: a 512-pixel picture on a
  processor in 10.5 s instead of 40 s, with at most 1 step of 255 difference. New section 6.5: the planner's
  memory and time forecasts checked on the Windows PC. Docs only: no code change.

## 2026-12-22 - Benchmark scores in the model lists, and minimum scores per kind of work (NBS-51)

### Added
- **Gateways > Benchmark scores**: choose the two files that NEXUS Engine's `nexus-bench` writes. The model lists of
  Agent chat and Missions then show a model's score, how much of it was only published by others, and what the model
  reached on this kind of computer ([features/benchmark-scores.md](features/benchmark-scores.md)).
- **Minimum scores** for chat, agent work, Autopilot and Auto Improve: on a score (0 to 1000) or on one benchmark. A
  model that is below a minimum, or that nobody measured, gets nothing; the chat and the Missions view say why. Behind
  a P2P-AI gateway the gateway checks a benchmark minimum for each of its computers (`requirements.min_score`).
- Entries can be picked by hand when a model's name differs from the one in the file.
- `core/src/bench_scores.rs`, nine `bench_*` commands in `app/src-tauri/src/bench.rs`, the settings file
  [`bench-scores.json`](configuration/bench-scores.md), `scripts/min_score_e2e.sh`
  ([page](commands/settings-share-checks.md)) and two pictures from `app/tests/docs-shots.mjs`.

### Changed
- `chat_send`, `agent_send` and `mission_start` ask `BenchStore::admit` first. Without a minimum nothing changes and no
  file is read.
- `core/src/client.rs`: a gateway's refusal of a minimum score is said in fixed words, never as a bare status number.

### Tests
- Core: format, clippy, 595 tests passed (7 more need a real server or model and are marked as such): [2026-12-22_181426Z_core_f0afe60](../HistoryTest/runs/2026-12-22_181426Z_core_f0afe60/RUN.md)
- Desktop shell: format and clippy without a warning: [2026-12-22_181427Z_shell_f0afe60](../HistoryTest/runs/2026-12-22_181427Z_shell_f0afe60/RUN.md)
- Window: 30 unit tests, type check, build, 290 checks in the built window, the two pictures of the guide: [2026-12-22_181445Z_ui_f0afe60](../HistoryTest/runs/2026-12-22_181445Z_ui_f0afe60/RUN.md)
- Two real gateways, a real node and a real model with a really measured score: accepted at a minimum it meets, refused at a higher one and where the gateway can't check: [2026-12-22_181446Z_core_f0afe60](../HistoryTest/runs/2026-12-22_181446Z_core_f0afe60/RUN.md)
- Ten safety checks taken out one at a time: a test noticed each of them: [2026-12-22_181447Z_core_f0afe60](../HistoryTest/runs/2026-12-22_181447Z_core_f0afe60/RUN.md)
- npm audit gate and cargo audit (no known vulnerability), census, website checks: [2026-12-22_181849Z_security-scan_f440241](../HistoryTest/runs/2026-12-22_181849Z_security-scan_f440241/RUN.md)

## 2026-12-22 - Public site: a new builder, guides written from the code, search, and this repository's documents

### Added
- 28 guides, 7 tutorials and 5 examples, each written from the source and read against it a second time by another
  reviewer. Every guide says in plain words what the part does, what is on or off, what does not work yet and which
  source files it follows ([features/site-pages.md](features/site-pages.md)).
- The site has a search, a side bar and a **Reference** section with the documents of this repository
  ([files/site-documents.md](files/site-documents.md)). Diagrams in them are drawn; before, they appeared as raw text or
  not at all.
- `site/examples/files/`: the files and three small programs that the example pages show, so a reader can run what the
  page prints ([files/site-example-files.md](files/site-example-files.md)).
- `site/tools/check-pages.mjs` and `pages.test.mjs`: a page that names a button, npm script, file, visual or document that
  does not exist fails the check ([commands/site-tools.md](commands/site-tools.md)).

### Changed
- The builder is the one of the NEXUS Engine and NEXUS Database sites. Pages are text files in `site/content/` and no
  longer text inside the program.
- The ten pictures in `docs/images/` show the current window and a sample project whose four tests really run
  ([commands/docs-screenshots.md](commands/docs-screenshots.md), run
  [2026-12-22_174035Z](../HistoryTest/runs/2026-12-22_174035Z_docs-shots_562eb95/RUN.md)). The site build copies them.
- The credits page is made from [CREDITS.md](../CREDITS.md), so it cannot fall behind it.
- [README.md](../README.md): there is no published release, so the first step is to build the app; the status section
  names the parts that are built since phase I5.
- `site/vercel.json`: pages may connect to this site only and show no frames; the rules for example apps that never
  existed are gone ([configuration/site-vercel.md](configuration/site-vercel.md)).

### Fixed
- The menu button of the site did nothing on a phone, and the choice of the light or dark theme was forgotten on the
  next page.
- Old pages said that the screenshots came from live runs of the finished app, named two npm scripts that do not exist
  and offered an installer that was never published.
- Six diagrams in `docs/features/` (account sign-in, local sandbox, turn checkpoints, VS Code extension, workspace lease)
  could not be drawn because of semicolons and coded angle brackets.

- Documents that had fallen behind: agent worktrees, path locks, turn checkpoints and rewind now say that their Windows
  checks passed on 2026-12-22; [files/app-data.md](files/app-data.md) names the files that are 0644 inside the closed data
  folder; [files/ide-settings-v1.md](files/ide-settings-v1.md) says that the import preview shows names only;
  [features/precommit-secret-scan.md](features/precommit-secret-scan.md) no longer says that `supply_chain_gate` is
  connected; [commands/live-nexus-e2e.md](commands/live-nexus-e2e.md) says that nexus-database must lie beside nexus-engine.

Run: [2026-12-22_175141Z_site_1ba38af](../HistoryTest/runs/2026-12-22_175141Z_site_1ba38af/RUN.md)

## 2026-12-22 - LTX concepts plan: Sana measured against SD-Turbo (copy refreshed)

### Changed
- `docs/roadmap/LTX-CONCEPTS-PLAN.md`: refreshed from the nexus-engine master, now 58 rows. Rows LTX-E28 to
  LTX-E30 (smaller load, sliced attention, planner hook) are built in nexus-engine. New section 4.5.2 with the first
  step of LTX-E31: at 1,024 pixels Sana-Sprint needs 28 s and SD-Turbo 46 s on a processor, equal at 512. New row
  LTX-E32: a faster convolution kernel for SD-Turbo. The conflict mender passed on Windows. Docs only: no code change.

## 2026-12-22 - Ideas plan refreshed: how NEXUS would open a Windows build of the Kairos fork (FQK-43)

### Changed
- [roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md](roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md): copied again from the
  nexus-engine master, now 43 rows. New section 4.7 and row FQK-43: NEXUS Desktop would find and open a Windows build
  of the owner's unofficial Kairos-IDE fork through a small published contract. The contract page is in nexus-engine
  (`docs/files/external-ide-contract.md`, draft). This IDE does not use it. It stays the default tile and keeps its
  own row FQK-41. The letter to the author is updated; it is ready and not sent. Docs only: no code change.

## 2026-12-22 - Public site: every visual follows the code

### Changed
- 55 of the 60 old panels of the Visuals page are now written from the source files, and each was read against them a
  second time by another reviewer. Together with the first one that makes 56 visuals. Each says whether the feature is
  on, off until you switch it on, experimental or partly built
  ([files/site-visual-flows.md](files/site-visual-flows.md)).
- The site check now fails on a visual that was not checked against the code. `site/tools/flows-legacy.json` is gone.

### Removed
- Four visuals of features that are not in this repository: keyboard shortcut grammar, telemetry switch, attaching an
  NXDB store, and the NXDB guard status. Several others kept their address and now show what exists instead, for
  example what a test run gets in its environment (no saved key) in place of a key vault that was never built.

### Fixed
- The text on a selected step or filter button of the Visuals page was dark on blue. It now has the right contrast,
  and so has the green of finished steps in the light theme.

Run: [2026-12-22_145626Z_site_bc397e9](../HistoryTest/runs/2026-12-22_145626Z_site_bc397e9/RUN.md)

Later the same day nine visuals were reworded: shorter, only what holds in every case, and with plain advice (save before
you change the folder, do not paste keys into a chat, apply a setup only from someone you trust).
Run: [2026-12-22_145828Z_site_17f6b35](../HistoryTest/runs/2026-12-22_145828Z_site_17f6b35/RUN.md)

## 2026-12-22 - Public site: no more totals of generated idea lists, and no private repository names

### Changed
- The Roadmap page of the public site is now written from `docs/ROADMAP.md`, the hybrid plan and the index of test
  runs when the site is built ([features/site-roadmap-page.md](features/site-roadmap-page.md)). The hand-typed page
  showed totals of the generated idea lists ("1,652,200 goals", "Verified & Released"). The audit note of 2026-12-19 at
  the top of those lists says that "verified" there only means that the rows were counted. The totals are also gone
  from the home page and the footer.

### Security
- Pages and data files of the public site no longer name a private NEXUS repository. The shared file
  `site/tools/ecosystem.mjs` has a new function `hidePrivate()`; the builder writes every page through it, and the
  site check fails when such a name is left ([files/site-ecosystem.md](files/site-ecosystem.md)). The documents in
  the repository are unchanged.

### Added
- `site/tools/ecosystem.test.mjs`: 8 tests of the shared cross-site rules (all spellings, paths, anchors, a long
  hostile text, and a stand-in site that breaks each rule).
  Run: [2026-12-22_141051Z_site_362212e](../HistoryTest/runs/2026-12-22_141051Z_site_362212e/RUN.md)

## 2026-12-22 - FocusQueue planning rows corrected; the owner's licence decision in the ideas plan (FQK)

### Fixed
- `docs/roadmap/universal-500k-wave2/E01.tsv`: the 2,500 generated FocusQueue rows said `verified_contract`, 250 of them
  as `NativePort`. FocusQueue publishes no licence and nothing of it was ported. The rows now say
  `ideas_only_no_licence`, as in nexus-engine since its pull request 530, and
  [the index page](roadmap/UNIVERSAL-500K-WAVE2-ECOSYSTEM-INDEX.md) explains it.

### Changed
- [roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md](roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md), refreshed from the
  nexus-engine master: the owner decided that every repository keeps its licence and that code derived from Kairos-IDE
  goes only into a separate, unofficial AGPL-3.0 fork (new section 4.6). Nothing from that fork enters this repository.
  The letter to the author is rewritten; it is ready and not sent, and only the owner sends it.
- `CREDITS.md`: the Kairos-IDE row says the same.

Documentation only. No code, `LICENSE` or `NOTICE` file changed.

## 2026-12-22 - Fixes from the third PC pass: window scroll bar, dark scroll bars, unsent text and forks

### Fixed
- The window no longer gets a scroll bar of its own. In Agent workspace the whole window could be scrolled by about
  1,300 pixels, which left empty space below the status bar (PC check at 8e9cdf3). Hidden labels for screen readers
  are positioned elements; inside a scrolling panel that was not itself positioned they were laid out against the
  page, far below the window. A scrolling panel now holds what is positioned inside it (`app/src/styles.css`, base
  layer), and the window itself cannot scroll. A new check walks every view and found the same fault in Extensions
  (113 pixels) and, in a low window, in Routing pages (15 pixels), where the view had no scrolling of its own; the
  side bar now scrolls such a view (`app/src/App.tsx`).
- Scroll bars are dark. WebView2 drew a bright white scroll bar track in the side panel; the page now declares the
  dark colour scheme, which also covers select lists and check boxes, and the scroll bar thumb has its own colour
  token (`--color-ide-scroll`, 3.2:1 or more against the panels).
- Agent chat: text typed but not sent is no longer carried into the chat of another folder. After **Fork** and
  **Open the fork** the text sat in the new chat's message box (PC check SHP-PC-5). On every change of folder the box
  is now emptied and the text is kept aside: a bar above the message box says so and offers **Put it in the message
  box** and **Discard**. It is never sent by itself and never written to disk (`app/src/components/ChatView.tsx`).
  See [features/rewind-and-fork.md](features/rewind-and-fork.md).
- Tests: `core/tests/repo_memory.rs` no longer hands git a path in Windows' `\\?\` form (`git worktree add` refused
  it there; the feature itself passed its PC check).

### Added
- `app/tests/ui-smoke.mjs`: for each of the 13 views at two window heights, the window must not be scrollable (also
  not by a script) and the status bar must end at the window's edge, and a failure names the element that sticks out;
  the page must declare the dark colour scheme and a scroll bar colour; unsent text must stay out of a fork's chat,
  come back only on request and never be sent.
- Run: [full ci.yml replay](../HistoryTest/runs/2026-12-22_133044Z_ide-app_8f42aef/RUN.md): core 572 passed, 0 failed, 6 ignored; shell
  format and lint clean; webview unit 23 of 23; ui-smoke 272 passed, 0 failed. Linux only: the Windows window is PC
  check SHP-PC-6 in [the plan](roadmap/SHEPRD-CONCEPTS-PLAN.md), recheck pending.

## 2026-12-22 - Site credits: FocusQueue has no licence; ideas plan refreshed (FQK)

### Fixed
- `site/tools/build.mjs` and the generated `site/credits/index.html`: FocusQueue was listed in a shared row under
  "Various / MIT". It now has a row of its own that says "No licence published" and "ideas only", as `CREDITS.md`
  already did. FocusQueue has no licence and none of its code was copied.

### Changed
- [Plan](roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md), the same text as the master copy in nexus-engine: row FQK-1
  part (b) is recorded as done, the draft letter wording follows, and new open decision 11 asks the owner for a
  licence route for any code derived from Kairos-IDE. No `LICENSE` or `NOTICE` file changed.
- Run: [site and docs checks](../HistoryTest/runs/2026-12-22_130554Z_site_79ee0b3/RUN.md) (site build, site
  check, ecosystem check, 8 workflow tests, mender check, roadmap inventory check and its 4 tests: all pass).

## 2026-12-22 - Public site: visuals are written from the code and checked against it

### Added
- `site/tools/flows/<id>.json`: one flow file per panel of the Visuals page. Every step names a source file of this
  repository and the names in it that do the work. First flow written from the code:
  `workspace-search-confinement` (`Workspace::search` in `core/src/workspace.rs`).
- `site/tools/flows.mjs` (the rules), `site/tools/check-flows.mjs` (command line checker) and
  `site/tools/flows.test.mjs` (13 tests with hostile inputs). Docs:
  [features/site-visual-flows.md](features/site-visual-flows.md),
  [files/site-visual-flows.md](files/site-visual-flows.md),
  [commands/site-check-flows.md](commands/site-check-flows.md).
- The Visuals page reads completely with JavaScript off: each panel is a plain list of its four steps, each with a
  link to the source file. On a screen narrower than 640 px the diagram is drawn top to bottom.

### Changed
- `site/tools/build.mjs` writes the Visuals page from the flow files and stops when one is malformed.
  `site/tools/check.mjs` fails when a flow cites a file or a name that is not in the repository.
- `site/assets/ide-visuals.js` no longer holds the text of the panels (2,843 lines before, 352 now). It draws the
  diagram from the page.
- The 59 panels not yet rewritten moved to `site/tools/flows-legacy.json` and are labelled "Not checked against the
  code" on the page.

### Removed
- The "metric" badges ("0 symlink escapes", "Stage 2/4 · Confined" and so on) and the file names under each box of
  the old panels. Nothing measured the first, and 32 of the file names (for example `core/src/fs.rs`,
  `core/src/sandbox.rs`, `core/src/search.rs`) are not in this repository.

### Fixed
- On a phone, a long code name in a panel made the whole page wider than the screen. The old diagram needed
  sideways scrolling on a phone.

## 2026-12-22 - Public site: only real site changes are deployed

### Added
- `.github/workflows/site-live.yml`: when a push to `main` changed a file under `site/`, the branch `site-live` is
  moved forward to that commit. Docs: [configuration/site-live-workflow.md](configuration/site-live-workflow.md).
- `site/tools/site-live.test.mjs`: 8 tests that run the workflow's script against a stand-in for the GitHub command.

### Changed
- `site/vercel.json`: Vercel deploys `site-live` and `site-preview/...` branches, and no longer `main`. The Vercel
  project's Production Branch has to be set to `site-live` in the dashboard.

### Removed
- `ignoreCommand` in `site/vercel.json`. A deployment it skips still counts toward Vercel's limit of 100 a day.

### Fixed
- [configuration/site-vercel.md](configuration/site-vercel.md) said it was not documented whether a skipped
  deployment counts. Vercel documents it: it counts. On 2026-12-22 the allowance ran out and new deployments were
  refused; of 134 first-parent commits on the four `main` branches in 24 hours, 3 changed a site.
## 2026-12-22 - Conflict mender: an old entry that only gained a blank line is reported as edited

### Fixed
- `scripts/mend_conflicts.py`: on a real merge the other side had added an entry and one blank line after an
  old entry. The merged file was right, but the report said "1 removed". Entries in a replaced run are now
  paired by their heading line, so that case reads "1 edited, 0 removed". Replaying the real merge with the
  fixed tool gives the same file as before. A whitespace edit against a real edit of the same entry is now
  refused as "both sides changed the entry" (before: "one side removed"). Three new tests (28 in all).
- Run: [mender fix](../HistoryTest/runs/2026-12-22_121201Z_tools-mender_3f9d90a/RUN.md): 28 of 28 tests pass,
  0 files with conflict markers, and the replay of the real merge gives "1 edited, 0 removed" and the same file.

## 2026-12-22 - LTX concepts plan: row LTX-E31 (copy refreshed)

### Changed
- `docs/roadmap/LTX-CONCEPTS-PLAN.md`: refreshed from the nexus-engine master. New engine row LTX-E31 with
  section 4.5.1: a native diffusion transformer engine with flow-matching samplers, candidates with licences and
  sizes checked at source, an honest size and a verdict. Plan only; nothing in this repository changes. 57 rows.

## 2026-12-22 - Plan: concepts from FocusQueue and Kairos-IDE (FQK)
### Added
- [`docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md`](roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md): a copy of the plan
  kept in nexus-engine (`FQK-1`..`FQK-42`). For this IDE it plans a version flag and a running marker (FQK-41), board
  record v2 and import from NEXUS (FQK-42, FQK-8), a start block that fits a budget (FQK-16), receipts for note
  proposals (FQK-15), held turns (FQK-26) and an archive-first finish (FQK-30). In NEXUS Desktop's "Choose your IDE"
  design this IDE stays the default. Docs only: no code change.
- `CREDITS.md`: the FocusQueue row is widened and a Kairos-IDE row is added. FocusQueue publishes no licence and
  Kairos-IDE is AGPL-3.0-only, so both are credited for ideas only; no code was copied and nothing is bundled.
- Run: [docs checks](../HistoryTest/runs/2026-12-22_115740Z_docs_c926435/RUN.md) (conflict-marker check, roadmap
  census check and its unit tests pass).
- Run after merging main: [docs checks](../HistoryTest/runs/2026-12-22_120510Z_docs_d6e022a/RUN.md), the same
  three checks pass.

## 2026-12-22 - Public site: linked with the other NEXUS sites from one checked list

### Added
- One list of the public NEXUS sites, `site/tools/ecosystem.json`, read by `site/tools/ecosystem.mjs`. The same
  files are kept in the four repositories that publish a site. The builder writes from it: a project bar under the
  page header, the "NEXUS projects" row of the footer, the project cards and table on the home page and the
  repository table on the credits page. Docs: [files/site-ecosystem.md](files/site-ecosystem.md).
- `site/tools/check-ecosystem.mjs` and the same rules inside `site/tools/check.mjs`: this site keeps the pages it
  promises to the other sites, links only to pages they promise, and links to no repository outside a public
  allow-list. `--live` asks the other sites over HTTPS. Docs:
  [commands/site-check-ecosystem.md](commands/site-check-ecosystem.md).
- [configuration/site-vercel.md](configuration/site-vercel.md): every key of `site/vercel.json`.

### Changed
- `site/vercel.json`: Vercel deploys only `main` and branches named `site-preview/...`, and skips a deployment
  when nothing under `site/` changed. On 2026-12-22 the four site projects had made 76 deployments in 24 hours,
  against an account limit of 100 a day.
- Site rebuilt (8 pages).

### Fixed
- Phone layout: wide tables and code blocks scroll inside their own box instead of widening the page.

### Removed
- The hand-written project lists on the home page, the credits page and in the footer.

## 2026-12-22 - LTX concepts plan and conflict mender (LTX-X1, LTX-I1)
### Added
- `docs/roadmap/LTX-CONCEPTS-PLAN.md`: copy of the nexus-engine plan with the ideas taken from LTX Desktop, the
  Lightricks repositories and ltx.io (ideas only). Rows LTX-I1..I7 are this repository's. Credits in `CREDITS.md`.
- `scripts/mend_conflicts.py`, `scripts/test_mend_conflicts.py` (25 tests) and `docs/commands/mend-conflicts.md`:
  after a merge, keeps both sides' entries of `docs/CHANGELOG.md` and `docs/SECURITY-LOG.md` from Git's base, ours
  and theirs versions, rebuilds the HistoryTest index, and refuses everything it is not sure about. `--check` fails
  when a tracked text file still holds conflict markers. Same file as in nexus-engine.
### Changed
- `.github/workflows/ci.yml`, job `supply-chain`: new step "No merge conflict markers in tracked files" (the tool's
  tests, then `--check`).

## 2026-12-22 - Windows fixes from the second PC pass: worktree removal, long paths, empty commits, panel width
### Fixed
- Agent worktrees (SHP-PC-3): finishing a worktree while another program has a file in it open no longer leaves a
  half-deleted folder. The folder is moved aside and back first; if that fails nothing is changed and the message says
  to close the file. A folder that an interrupted removal left behind (state `leftover`) can now be finished: its
  remaining files are listed and removed after the second click. Paths over 260 characters work
  (`core.longpaths=true` on worktree git calls). `core/src/agent_worktrees.rs`, `WorktreesSection.tsx`.
- Checkpoints: a repository whose commit is empty works with git 2.56 (`git add -u` without a pathspec); this also
  turned the GitHub "core" check red. A data folder in Windows' `\\?\` form no longer breaks the private index.
- Path locks: the wait for the lock table is 15 s instead of 3 s (one timeout was seen under a heavy build).
- Outside agents (A2A) panel: the long SHA-256 line and the form rows wrap instead of widening the panel
  (`A2APanel.tsx`); ui-smoke measures the panel at four widths while the write question shows.
- Tests: `core/tests/agent_worktrees.rs` no longer depends on Git for Windows' `core.autocrlf` or passes `\\?\` paths
  to git.

## 2026-12-22 - Repository memory: notes shared by all worktrees (SHP-5)
### Added
- Agent workspace has a **Repository memory** panel: plain Markdown notes about the open repository, shared by its main
  checkout and every worktree, kept in the app's data folder (`core/src/repo_memory.rs`,
  `app/src-tauri/src/memory.rs`, `app/src/components/RepoMemoryPanel.tsx`). Read, add, edit, search, delete.
- Off by default, per repository: the Agent chat assistant can get the index note `MEMORY.md` and the notes that match
  the message, each within its **own** character limit, marked as untrusted notes. **Show what is sent** shows the
  exact text. With it on, the assistant can propose a note (`propose_note`); it is saved only after Accept.
- Shell commands `memory_list`, `memory_read`, `memory_save`, `memory_delete`, `memory_search`,
  `memory_settings_set`, `memory_preview`, `memory_accept`, `memory_reject`.
  [features/repository-memory.md](features/repository-memory.md).
### Changed
- `agent_send` puts the notes block in front of the newest message and offers `propose_note` when the person turned
  notes on for the repository; otherwise a turn is unchanged.

## 2026-12-22 - Rewind and fork in Agent chat (SHP-9, IDE half)
### Added
- **Rewind:** each of your prompts in a stopped, saved chat has **Rewind**. It cuts the conversation back to before that
  prompt and puts the prompt back into the message box. With the box ticked and `rewind files` typed, the files go back
  too, through the checkpoint taken when that turn started (the existing restore, which saves the current state first).
  When no such checkpoint exists the box is grey and the panel says why. **Put them back** restores the removed messages
  until you send something new or close the app (`core/src/rewind_fork.rs`, `app/src-tauri/src/rewind.rs`,
  `app/src/components/RewindFork.tsx`).
- **Fork:** each answer has **Fork**. It shows a text excerpt of the conversation up to that answer (tool steps as one
  line each, 32 KiB cap) for you to edit, then makes an agent worktree and a new chat there that starts with the excerpt.
  No tool is run again and nothing is sent to a model. [features/rewind-and-fork.md](features/rewind-and-fork.md).
- Shell commands `chat_turn_checkpoint`, `chat_rewind_preview`, `chat_rewind`, `chat_rewind_undo`, `chat_fork_preview`,
  `chat_fork`.
### Changed
- An Agent turn's start checkpoint is now linked to the turn: its id is stored on that turn's prompt in the chat file
  (`messages[].checkpoint`, optional). `checkpoints::auto_held` and `Checkpoints::create_or_same` return the id of the
  checkpoint that holds the current files; `auto` and `create_if_changed` behave as before.
- `ChatStore::guard` gives a per-chat OS file lock; deleting a chat also removes its lock file.

## 2026-12-22 - Windows fixes from the PC checks: checkpoint line endings and long paths, shared lock table
### Fixed
- Checkpoints (SHP-PC-1): a restore no longer turns LF files into CRLF when the person's git has `core.autocrlf=true`
  (the Git for Windows default), and files with paths over 260 characters are no longer left out. Every checkpoint git
  call pins `core.autocrlf=false`, `core.safecrlf=false`, `core.longpaths=true` (`core/src/checkpoints.rs`).
- Path locks (SHP-PC-2): two IDE windows no longer damage the lock table. Saves use a unique temporary file, every
  load-change-save holds an OS file lock (`agent_locks::guard`), and a table that cannot be read is moved to `.bad`
  and replaced by an empty one instead of failing until deleted by hand (`core/src/agent_locks.rs`,
  `app/src-tauri/src/locks.rs`).

## 2026-12-22 - Test rail: tests listed while a run is going (SHP-8)
### Added
- Run and test shows a side panel that lists each test as it passes, fails or is skipped, with counts so far
  (`core/src/test_rail.rs`, `app/src/components/TestRail.tsx`; `run_start` takes an `onRail` channel). It reads pytest,
  unittest, go, cargo, TAP and the marks of jest, vitest, mocha and node. The command's exit status stays the verdict.
  Live with the local runners; the gateway sends its output at the end. [features/test-rail.md](features/test-rail.md).
### Changed
- Test runs started by the person use `pytest -v`, `unittest discover -v` and `go test -v`, and keep the start and the end
  of long output instead of only the start.

## 2026-12-22 - Checkpoints leave likely secrets out and restore never loses an unsaved file (SHP-2)
### Added
- Untracked files whose names look like secrets (`.env`, private keys, credentials files; list in
  [features/turn-checkpoints.md](features/turn-checkpoints.md)) are left out of checkpoints. A checkpoint by hand names them
  and asks; each checkpoint records and shows what it left out or includes (shell command `checkpoint_secrets`,
  `checkpoint_create` takes `include`).
- Tests for two earlier fixes: replacing the budget while a turn starts, and opening another folder during a turn. Their
  logic moved from the shell to `core/src/agent_turn.rs` (`replace_budget`, `switch_folder`, `return_pending`).
### Changed
- `checkpoint_restore` returns the safety checkpoint and the files left as they are. A restore rewrites only files that
  differ, so unchanged files keep their time stamps.
### Fixed
- Restoring a checkpoint could overwrite an ignored file that the checkpoint or its commit held (for example a `.env` that
  was committed once and ignored later), and could remove ignored files in a folder that stood where the checkpoint has a
  file. Neither was in the safety checkpoint, so the content was lost.

## 2026-12-22 - Agent worktrees and overlap reports (SHP-3, SHP-4)
### Added
- Source Control > **Agent worktrees**: a separate checkout and branch for an agent in the app's data folder; open it, go
  back, finish it after a report of what would be lost (`core/src/agent_worktrees.rs`, shell
  `app/src-tauri/src/worktrees.rs`). [features/agent-worktrees.md](features/agent-worktrees.md).
- Source Control > **Plans in this repository** and a check of staged files against other agents' plans; the chat agent
  announces the paths it proposes (`core/src/overlap.rs`, shell `app/src-tauri/src/overlap.rs`).
  [features/overlap-reports.md](features/overlap-reports.md).
- Source control, checkpoints and agent commits work when the open folder is a linked Git worktree.
- 10 shell commands, 12 integration tests, 13 ui-smoke checks.
### Fixed
- The commit message box no longer shrinks to a line when the Source Control view is longer than the window.
### Security
- A `.git` folder with a `commondir` file could hide program-running settings from the check; it is refused (CWE-829).

## 2026-12-22 - Checkpoint labels in a narrow side bar
### Fixed
- Source Control > Checkpoints: a checkpoint's label has its own line. Beside the date and buttons it could shrink to
  nothing, which also failed the UI smoke test on GitHub since the view was added
  (`app/src/components/CheckpointsSection.tsx`).

## 2026-12-22 - Publish from the workspace (CSH-23 done)
### Added
- Community hub > **Publish** (`app/src/components/PublishPanel.tsx`; shell `app/src-tauri/src/community_publish.rs`;
  core `core/src/community_publish.rs`): choose a folder or files of the open folder, fill in the package details, read a
  redaction review (rule, file, line, never the text), confirm, and get a signed `nexus-share-v1` package folder. A
  separate button lists it on the active gateway's hub. Packing, cleaning and signing are done by nexus-engine's
  `nexus-share`, which must be installed. [features/community-panel.md](features/community-panel.md).
- Setting `community-publish.json`: [configuration/community-publish.md](configuration/community-publish.md).
### Fixed
- `core/src/secret_redactor.rs` could stop with a panic on a very long line of multi-byte text after a key header or a
  secret-like name (CWE-248).
### Security
- See `SECURITY-LOG.md` (CWE-22, 59, 78, 88, 200, 345, 367, 400, 426, 532).

## 2026-12-22 - Chat agent path locks, automatic checkpoints, tested budget hook (SHP-1, SHP-2, SHP-14)
### Added
- The chat agent claims a path lock before each proposed change and again when the change is accepted; it is refused with
  a reason while another agent holds the path, and its locks end with the turn (`core/src/agent_turn.rs`,
  `agent_locks::TurnLocks`). [features/agent-path-locks.md](features/agent-path-locks.md).
- Source Control > Checkpoints: switch for automatic checkpoints around agent turns, per folder, off by default (commands
  `checkpoint_auto_get`, `checkpoint_auto_set`). [features/turn-checkpoints.md](features/turn-checkpoints.md).
- 10 integration tests of whole turns against an HTTP fake gateway, 2 core tests, 3 ui-smoke checks.
### Changed
- Budget tokens now count every model step, including tool results, so figures are higher than before.
  [features/task-budgets.md](features/task-budgets.md).
- Pruning removes automatic checkpoints beyond 10 before the person's own.
### Fixed
- A turn refused by the gateway after a tool-only step was given back to the budget although it had been answered.
- Setting a budget at the moment a turn starts could lose that turn's reservation.
- Opening another folder while an answer came in carried the old folder's proposed changes into the new one.

## 2026-12-22 - Path locks, review notes and task budget in the app (SHP-1, SHP-6, SHP-14 UI)
### Added
- Agent workspace › Path locks (`app/src/components/PathLocksPanel.tsx`, shell `app/src-tauri/src/locks.rs`): holder,
  path, age and waiters of the open folder's agent locks; person-only Force unlock after a second click.
  [features/agent-path-locks.md](features/agent-path-locks.md).
- Review notes beside every diff (`app/src/components/ReviewNotesPanel.tsx` in `DiffReview.tsx`, shell
  `app/src-tauri/src/review.rs`): numbered line or file notes, click a line to pick it, send button labelled by the
  core; the prompt goes into the Agent chat box (held while an answer runs, Copy only while an approval waits).
  [features/review-notes.md](features/review-notes.md).
- Agent chat › Budget (`app/src/components/BudgetBar.tsx`, shell `app/src-tauri/src/budget.rs`): turn, token and
  second limits for Agent turns; `agent_send` reserves before dispatch, releases on a refused turn, settles after;
  Pause, Extend and Resume. [features/task-budgets.md](features/task-budgets.md).
- 15 shell commands and 16 ui-smoke checks.
### Security
- Force unlock, budget extend and resume pass the person actor only from the person's UI; review batches are never
  typed while the agent waits on an approval; the budget refuses a turn before anything is sent.

## 2026-12-22 - Community hub view (CSH-23, part)
### Added
- Community hub view (`app/src/components/CommunityPanel.tsx`; shell `app/src-tauri/src/community.rs`; core
  `core/src/community.rs`): search the active gateway's community hub by text, kind, category, verified publishers
  and a mature switch; open an item to see its signed manifest, files and README as plain text; install skills,
  prompts, workflows, quorums, routers and MCP toolkits as text files into `.nexus/community/` of the open folder.
  Other kinds open in NEXUS. `Workspace::create_dirs`. [features/community-panel.md](features/community-panel.md).
### Security
- Manifest CID and Ed25519 signature checked in Rust (hybrid v2: Ed25519 half); every file's size and SHA-256
  checked before writing; no links, no overwrites, nothing run; scripts need a tick.

## 2026-12-22 - Minimum benchmark score per agent role (roadmap)
### Changed
- Owner ask 2026-12-22 (choose a model or peer by a minimum score on a named benchmark): pointer page
  `docs/roadmap/NETWORK-BENCHMARK-SCORING.md` gains row NBS-51 (floor per agent role, scores in the model picker). Docs only.

## 2026-12-22 - A2A: adopt agents from a NEXUS hub's directory (A2A-4a, IDE side)
### Added
- Outside agents (A2A) panel: **Adopt from a NEXUS hub's directory** lists the members of an allow-listed hub's signed
  directory and adds a chosen member after its card verifies with the listed key (`core/src/a2a.rs`
  `Net::directory`/`verify_directory`; shell commands `a2a_directory`, `a2a_adopt`). See
  `docs/features/a2a-dispatch.md`.
### Security
- Directories must verify with the hub's pinned key, be current (at most 2 h valid) and have only well-formed
  entries; the webview never supplies a card address or key when adopting.

## 2026-12-22 - Checkpoints in Source Control (SHP-2 UI)
### Added
- Source Control › Checkpoints (`app/src/components/CheckpointsSection.tsx`, shell `app/src-tauri/src/checkpoints.rs`):
  take a labelled checkpoint, see the changes since one (text only), restore after a second click; the state before a
  restore is saved and listed. Four ui-smoke checks. [features/turn-checkpoints.md](features/turn-checkpoints.md).

## 2026-12-22 - Sheprd concepts: review notes (SHP-6) and task budgets (SHP-14)
### Added
- `core/src/review_notes.rs`: numbered line and file notes on an agent's changes, built into one prompt (`path:line`,
  fenced quoted line, note); later sends carry only new or edited notes; a batch for a busy agent can be withdrawn;
  never delivered to an agent asking the person. [features/review-notes.md](features/review-notes.md).
- `core/src/budgets.rs`: turn/token/second budgets with one root ledger; a turn is reserved before dispatch and
  returned if delivery is refused; pause on reach; only the person extends or resumes; helper agents share the ledger.
  [features/task-budgets.md](features/task-budgets.md).
### Security
- OWASP LLM01/CWE-74, CWE-22/20/117/190/400/770, NIST AC-3/AC-6; see `SECURITY-LOG.md`.

## 2026-12-21 - Plan: omasheet concepts (OMS)
### Added
- [roadmap/OMASHEET-CONCEPTS.md](roadmap/OMASHEET-CONCEPTS.md): this repo's rows of the omasheet concepts plan (ideas from omasheet, MIT, no code copied); full
  plan in nexus-engine `docs/roadmap/OMASHEET-CONCEPTS-PLAN.md`, shared `.nxs` format OMS-X1.

## 2026-12-21 - Sheprd concepts: agent path locks (SHP-1) and turn checkpoints (SHP-2)
### Added
- [roadmap/SHEPRD-CONCEPTS-PLAN.md](roadmap/SHEPRD-CONCEPTS-PLAN.md): brainstorm and plan (SHP-1..25 for NEXUS, the IDE
  and TandemForge, SHP-N1..N15 for nexus-p2p-network) from the Sheprd agent workspace (Apache-2.0; concepts only, no
  code copied). Same file in nexus-engine (master), nexus-p2p-network and TandemForge.
- `core/src/agent_locks.rs`: path-scoped advisory locks between agents: atomic multi-path claims, component-prefix
  conflicts, idle expiry, turn-scoped leases, FIFO waiters with a starvation barrier, deadlock refusal by wait-for
  graph cycle search, person-only force unlock, audit events, persisted table. [features/agent-path-locks.md](features/agent-path-locks.md).
- `core/src/checkpoints.rs`: turn checkpoints as hidden Git refs (`refs/p2p-ide/checkpoints/`): capture of tracked and
  untracked, not-ignored files through a private index, list, diff, restore with a safety checkpoint, newest 50 per
  branch. [features/turn-checkpoints.md](features/turn-checkpoints.md).
- `scm::Repo::run_env` (crate-internal: per-call extra environment such as `GIT_INDEX_FILE`) and
  `Workspace::remove_file` (cap-std removal of one file or link).
### Security
- CWE-362/367/833/22/59/88/117/400/20; see `SECURITY-LOG.md`. UI wiring of both is the next step (plan rows stay `[~]`).
- Run (commit `e87b7a9`): [core](../HistoryTest/runs/2026-12-21_100002Z_ide-core_e87b7a9/RUN.md) fmt and clippy clean, 449 passed (lib 437), 0 failed.

## 2026-12-21 - Plan: network benchmark scoring (NBS)
### Added
- [roadmap/NETWORK-BENCHMARK-SCORING.md](roadmap/NETWORK-BENCHMARK-SCORING.md): this repository's rows of the network
  benchmark scoring plan (full plan: nexus-engine `docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md`). Docs only.

## 2026-12-21 - Plan: community sharing hub (CSH)
### Added
- [roadmap/COMMUNITY-SHARING-HUB.md](roadmap/COMMUNITY-SHARING-HUB.md): this repository's rows of the decentralized
  community sharing hub plan (full plan: nexus-engine `docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`). Docs only.

## 2026-12-21 - A2A dispatch from the Agent workspace (plan A2A-3, owner decision "Full core opt in")
### Added
- `core/src/a2a.rs`: A2A 1.0 client for the IDE. Allow-list `<app data>/a2a/agents.json` (same format as NEXUS `nexus a2a`), pinned Ed25519 card keys checked against the card's JWS EdDSA signature over its RFC 8785 form on add and on every call, https-only addresses (http only to this computer), JSON-RPC only on the card's own host, tokens only from `NEXUS_A2A_TOKEN_*` variables, remote text cleaned and labelled untrusted, 4 MiB answer cap. URLs parsed with ureq's `http::Uri` (no new dependency).
- `app/src-tauri/src/a2a.rs`: commands `a2a_status`, `a2a_agents`, `a2a_add`, `a2a_remove`, `a2a_dispatch`, `a2a_task`, `a2a_decide`. Remote answers become board notes written as the **model** actor; approving a remote write is a person click quoting the approval id and arguments SHA-256.
- `app/src/components/A2APanel.tsx`: "Outside agents (A2A)" section in the Agent workspace; `ipc.ts` wrappers.
- `core/tests/a2a.rs` (5 tests, mock agent on loopback) and `core/tests/vectors/a2a_go_card.json` (a card signed by the NEXUS P2P Go gateway, proving Go signer / Rust verifier agreement); 4 new ui-smoke checks.
- `docs/features/a2a-dispatch.md`.
### Security
- Off unless `NEXUS_A2A_CLIENT=1` and NEXUS Offline Mode is off (fail closed). CWE-345/347, CWE-918, CWE-319, CWE-522, CWE-74/150, OWASP LLM01; see `SECURITY-LOG.md`.
- Runs (commit `ec45035`): [core](../HistoryTest/runs/2026-12-21_041833Z_ide-core_ec45035/RUN.md) lib 421 + A2A 5 passed, 0 failed; [shell](../HistoryTest/runs/2026-12-21_041854Z_ide-shell_ec45035/RUN.md) fmt/clippy clean; [webview](../HistoryTest/runs/2026-12-21_041855Z_ide-webview_ec45035/RUN.md) npm test 19/19, ui-smoke 172/172; [supply chain](../HistoryTest/runs/2026-12-21_042043Z_ide-supply-chain_ec45035/RUN.md) npm audit gate passed, cargo audit no vulnerabilities.

## 2026-12-20 - nexus-sbom CLI and release-workflow provenance wiring (audit item #16)
### Added
- `core/src/sbom_cli.rs` + `core/src/bin/nexus-sbom.rs`: the **`nexus-sbom`** command-line tool over the `core::sbom` library. `nexus-sbom attest` builds a CycloneDX SBOM of named release artifacts and an Ed25519-signed SLSA/in-toto provenance over the SBOM and every artifact (each pinned by SHA-256), writing both and printing the signer's **public** key; `nexus-sbom verify` checks a provenance against a pinned public key and re-hashes every subject, failing closed (exit 3) on any mismatch. Tiny built-in `--flag value` parser (no new dependency); artifact count bounded (max 4096); the signing key is read from an operator-controlled dir and never printed. Exit codes: 0 ok / 1 io-or-sbom / 2 usage / 3 verify.
- `docs/commands/nexus-sbom.md`: command page — every flag, exit code, security note and examples.
- `docs/configuration/release-signing.md`: the `PROVENANCE_SIGNING_SEED_B64` secret, the runtime key file and how to publish/pin the public key.
### Changed
- `.github/workflows/release.yml` (`attach-release`): builds `nexus-sbom` from the just-tested checkout and, when `PROVENANCE_SIGNING_SEED_B64` is set, attests the published assets and uploads `sbom.cyclonedx.json`, `provenance.intoto.json` and `provenance-public-key.txt`; when the secret is unset it skips signing with a notice (the release still ships `SHA256SUMS.txt`). This closes the **generation** half of audit item #16 ("Signed Release Checksums & SBOMs"); the library closed the verification half.
- `core/src/lib.rs`: `pub mod sbom_cli;`; `core/src/sbom.rs`: added `verifying_key_from_b64` helper for the CLI's `--pub` flag.
- **Honest scope:** `release.yml` is tag-triggered, so the signing path is not exercised by PR CI; the CLI it calls is fully unit-tested in the `core` gate and was smoke-tested end-to-end (attest → verify → tamper-detect) before merge.
- Run (commit `6735625`): [core sbom_cli tests + CLI smoke](../HistoryTest/runs/2026-12-20_163005Z_sbom-cli_6735625/RUN.md) — 8 unit passed, 0 failed; end-to-end attest/verify/tamper verified.
### Security
- CWE-345/347 (verification pins the embedded key and re-hashes subjects — delegated to `core::sbom`), CWE-20/CWE-770 (unknown subcommand / missing flag → usage error; artifact count bounded), CWE-532/200 (signing key never printed; errors carry no key material), CWE-798 (CI seed from a secret, never committed), CWE-276 (key file written `umask 077` + `chmod 600`, outside the uploaded asset dir, deleted after use). See `SECURITY-LOG.md`.

## 2026-12-20 - Lexical symbol outline (roadmap D01/D09, audit item #14)
### Added
- `core/src/symbol_outline.rs`: a dependency-free, language-aware **lexical** symbol outline for Rust, JS/TS, Python and Go, so the IDE shows a document outline and offers jump-to-symbol without the Node extension host (also backs the `outline.rs` source the site already advertised). `outline(lang, src)` returns an `Outline` tree of `Symbol { kind, name, line, end_line, children }`; `outline_path(path, src)` picks the language from the extension. It blanks comments and all string-literal styles (Rust raw strings, Python triple-quotes, JS template literals) in one linear pass, then detects declaration keywords and nests by brace depth (C-family) or indentation (Python). Rust `impl` names the implemented type (`impl Trait for Type` → the type, generics stripped); JS/TS class-method shorthand is detected only inside a block and only when a body brace follows and the name is not a control keyword; Go methods via the receiver group. **Honest scope:** lexical/heuristic, not a semantic AST — it does not resolve types, macros or cfg; a full AST needs a per-language parser (the extension host). No regex (ReDoS-free); input/symbol-count/depth/name-length all bounded. Standard library only; **no new dependency**.
- `docs/features/symbol-outline.md`: feature page (flow diagram, threat model, API, limitations, honest-scope note).
### Changed
- `core/src/lib.rs`: `pub mod symbol_outline;`.
- Closes the audit's D01/D09 "AST / Symbol-Outline" MISSING gap at the lexical level; a semantic AST remains the extension-host path.
- Run (commit `1cf2683`): [core symbol_outline unit tests](../HistoryTest/runs/2026-12-20_161215Z_symbol-outline_1cf2683/RUN.md) — 16 passed, 0 failed.
### Security
- No regex (CWE-1333); bounded input/symbols/depth/name (CWE-400, CWE-770); identifier-only names (CWE-20); outline carries no file contents, paths or secrets (CWE-209, CWE-532, CWE-200). Pure function; reads no files and runs no code. (No `SECURITY-LOG` entry — this is a feature with defensive bounds, not a patch to a prior control.)

## 2026-12-20 - SLSA provenance and SBOM (roadmap P12, audit item #17)
### Added
- `core/src/sbom.rs`: generate a CycloneDX 1.5 SBOM and a signed SLSA provenance attestation for what the IDE ships or installs. `Sbom::from_installed_extensions(&[Installed])` / `Sbom::new(components)` validate, de-duplicate and sort components (deterministic, diffable), rejecting floating versions (`"latest"`), bad digests and bad purls; a local unverified `.vsix` gets no hash/purl and `verified_publisher = false` (truthful provenance). `to_cyclonedx_json()` emits the SBOM; `digest()` is its content hash. `Subject::for_file(root, rel)` hashes a release artifact (path-confined, symlink-refused, size-capped). `ProvenanceBuilder::new(build_type, builder_id).build(subjects, resolved, finished_on)` builds an in-toto Statement v1 with an SLSA provenance v1 predicate (refuses a statement with no subject). `ProvenanceSigner::{generate, from_seed, load_or_create(data_dir)}` is an Ed25519 identity (persisted owner-only, atomically); `sign(&statement)` yields a `SignedProvenance`. `SignedProvenance::verify_and_check(bytes, &expected_pub, root)` parses, verifies the signature against the pinned key (embedded key must equal expected key - a regenerated/re-signed attestation is rejected), then re-hashes every subject file and returns a `SubjectReport` whose `ok()` is true only when nothing drifted. Domain-separated, length-prefixed signing pre-image; bounded parse size and component/subject counts. All deps already present; **no new dependency**.
- `docs/features/slsa-provenance-sbom.md`: feature page (flow diagram, threat model, API, usage, limitations).
### Changed
- `core/src/lib.rs`: `pub mod sbom;`.
- Closes the audit's "SLSA-Provenance-SBOM MISSING" gap and adds the verification half of the "Signed Release Checksums & SBOMs" item. Wiring the release workflow to emit the SBOM + signed provenance and publish the signer's public key lives in CI/`app` and is a contained follow-up; the library is verified here.
- Run (commit `b8d309f`): [core sbom unit tests](../HistoryTest/runs/2026-12-20_160032Z_sbom_b8d309f/RUN.md) — 16 passed, 0 failed.
### Security
- See `docs/SECURITY-LOG.md` (2026-12-20 — SLSA provenance and SBOM).

## 2026-12-20 - Zero-trust startup integrity self-check (roadmap D08, audit item #15)
### Added
- `core/src/startup_integrity.rs`: a signed baseline manifest of critical files (`rel`, SHA-256, `len`) and a fail-closed startup check. `IntegrityManifest::build(root, rels, now)` hashes each file (symlink-refused, bounded, path-confined), sorts entries; `sign(&SigningKey)` wraps it as a `SignedManifest` (Ed25519 over a domain-separated, length-prefixed pre-image). `SignedManifest::verify(&expected_pubkey)` refuses the manifest unless it is signed by the key the app trusts (a regenerated baseline under another key is rejected); `verify_and_check(bytes, &expected, root)` parses, verifies the signature, then re-hashes every file and returns an `IntegrityReport` (`matched`/`missing`/`changed`/`unreadable`) whose `ok()` is true only when nothing drifted. Strict bounded parsing, duplicate-path rejection, paths/secrets kept out of errors. All deps already present; **no new dependency**.
- `docs/features/startup-integrity-check.md`: feature page (flow diagram, threat model, API, usage, limitations).
### Changed
- `core/src/lib.rs`: `pub mod startup_integrity;`.
- Closes the audit's "no startup integrity self-check" gap. Choosing the critical-file set, embedding the trusted key, generating the manifest at release and calling `verify_and_check` on launch live in `app/src-tauri` (cannot build headless) and are a contained follow-up; the library is verified here.
- Run (commit a08c8bd): [core startup_integrity unit tests](../HistoryTest/runs/2026-12-20_154805Z_startup-integrity_a08c8bd/RUN.md) — 11 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--zero-trust-startup-integrity-self-check-roadmap-d08).

## 2026-12-20 - Reproducible extension lockfiles (roadmap D08, audit item #19)
### Added
- `core/src/extension_lockfile.rs`: a lockfile that pins each installed Open VSX extension's exact `version` and the SHA-256 of the verified `.vsix` (plus `verified_publisher`), so a settings export can be reproduced and verified — closing the gap that export recorded ids only. `from_installed`/`from_store` build it (local side-loaded or hashless installs go to `skipped_local`, never pinned); `parse` validates size/schema/ids/versions/hex and rejects unknown fields and duplicate ids; `install_plan()` returns pinned `(id, version)` pairs (never `latest`); `diff_against_installed`/`verify_store` return a `LockDiff` (`satisfied`/`missing`/`version_mismatch`/`hash_mismatch`/`extra`) with `is_reproduced()` and `has_integrity_finding()` — a same-version hash mismatch is a distinct, high-severity integrity finding (possible tampering/substitution). `serde`-serializable; **no new dependency**.
- `docs/features/extension-lockfile.md`: feature page (flow diagram, threat model, API, usage, limitations).
### Changed
- `core/src/lib.rs`: `pub mod extension_lockfile;`.
- Closes the audit's "settings export saves extension ids only, no versions or hashes" gap. Embedding the lockfile in the exported settings `Bundle` and driving install + live `LockDiff` from the app import flow live in `settings_io.rs`/`app/src-tauri` and are a contained follow-up; the lockfile library and verification are verified here.
- Run (commit 04f7760): [core extension_lockfile unit tests](../HistoryTest/runs/2026-12-20_154004Z_ext-lockfile_04f7760/RUN.md) — 10 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--reproducible-extension-lockfiles-roadmap-d08).

## 2026-12-20 - Per-command risk classification badges (roadmap D04, audit item #11)
### Added
- `core/src/command_risk.rs`: advisory `classify(argv) -> RiskReport` returning a risk level (`low`/`medium`/`high`) plus fixed, human-readable reasons, for the run-approval UI. Flags destructive filesystem use, privilege escalation, shell/eval, remote fetch, network egress, package installs (detected at `argv[0]` or `argv[1]` so `sudo apt-get install` is caught), git history rewrites, permission changes, secret-file reads and general-purpose interpreters. Deny-by-default: a program not on the read-only/build-tool allow-list, and an empty argv, are at least `medium` (never silently `low`). Linear, bounded scanning only — no regex (ReDoS-free, CWE-1333); reasons are static strings (no argument content echoed, CWE-532/200). `serde`-serializable; **no new dependency**.
- `docs/features/command-risk-badges.md`: feature page (flow diagram, threat model, API, usage, limitations).
### Changed
- `core/src/lib.rs`: `pub mod command_risk;`.
- Closes the audit's "no per-command risk badges" gap. Showing the badge on the Tauri approval prompt lives in `app/src-tauri` (cannot build headless) and is a follow-up; the classification library is verified here. This is advisory only — the per-run human approval gate and the sandbox runner remain the real controls.
- Run (commit 2f6703f): [core command_risk unit tests](../HistoryTest/runs/2026-12-20_152855Z_command-risk_2f6703f/RUN.md) — 15 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--per-command-risk-classification-badges-roadmap-d04).
## 2026-12-20 - Signed execution receipt archival (roadmap D04, audit item #10)
### Added
- `core/src/exec_receipt.rs`: an append-only, signed, hash-chained archive of command/test executions. `ExecOutcome::from_parts(argv, cwd, exit_code, duration_ms, stdout, stderr)` builds the recorded facts — the command is the joined argv redacted via `core::secret_redactor` and length-capped, and stdout/stderr are reduced to SHA-256 digests (never stored verbatim). `ReceiptSigner` holds an Ed25519 key (`from_seed`, `generate`, or `load_or_create(data_dir)` persisting one owner-only, atomically-created, symlink-refused key file). `ReceiptArchive::open(path)` verifies the whole file end to end and **fails closed** (`Broken { verified }`) rather than appending onto tampered history; `append(signer, outcome, now_unix)` signs and appends a record chained to the tip (caller-supplied time, deterministic). `verify_records` / `verify_file` return records only when the chain is fully intact; `verify_file_signed_by(path, signer_id)` additionally pins the archive to one signer (non-repudiation). Each record carries `signer_pub`, a 40-hex `signer_id`, the base64 `sig`, `prev_hash` and `record_hash`. All dependencies already in the tree; **no new dependency**.
- `docs/features/signed-execution-receipts.md`: feature page (flow diagram, threat model, API, usage, limitations).
### Changed
- `core/src/lib.rs`: `pub mod exec_receipt;`.
- Closes the audit's "no signed execution receipts" gap. Appending a receipt after every run and a receipts viewer live in `app/src-tauri` (cannot build headless) and are a follow-up; the library behaviour is verified here.
- Run (commit 17a5a63): [core exec_receipt unit tests](../HistoryTest/runs/2026-12-20_152206Z_exec-receipt_17a5a63/RUN.md) — 14 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--signed-execution-receipt-archival-roadmap-d04).

## 2026-12-20 - One-click mission snapshot rollback (roadmap D02, audit item #3)
### Added
- `core/src/mission_snapshot.rs`: capture + one-click rollback of a whole mission's workspace changes. `capture_paths(ws, mission_id, label, rels, now)` snapshots each named file's content + version (missing → `content:None`; non-UTF-8 → `skipped_binary`); `capture_tree` does a bounded whole-workspace scan. `restore(ws, &snap) -> RestoreReport` reverts each file to the snapshot: identical → `unchanged`, different → written back against the **current** version (`restored`), gone → `recreated`, a race → `conflicts` (left as-is, not clobbered, CWE-367). `created_files`/`restore_with_created` report mission-created files (`created_since`) — core has no delete API, so they are reported, never auto-deleted. Bounded by `MAX_SNAPSHOT_FILES=5000` + `MAX_SNAPSHOT_BYTES=64 MiB` (CWE-400/CWE-770). `MissionSnapshot` is `serde`-serializable. Pure `std` + `serde` + `crate::workspace`; **no new dependency**.
- `docs/features/mission-snapshot-rollback.md`: feature page (flow diagram, threat model, API, usage, limitations).
### Changed
- Closes the audit's "no one-click mission rollback" gap. Persisting the snapshot across restarts and an Undo-mission button live in `app/src-tauri` (cannot build headless) and are a follow-up; the library behaviour is verified here.
- Run (commit 5b21c2d): [core mission_snapshot unit tests](../HistoryTest/runs/2026-12-20_151029Z_mission-snapshot_5b21c2d/RUN.md) — 7 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--one-click-mission-snapshot-rollback-roadmap-d02).

## 2026-12-20 - Per-hunk edit acceptance & undo-after-accept (roadmap D03, audit items #1/#2)
### Added
- `core/src/edit_hunks.rs`: per-hunk partial acceptance of a proposed agent change and undo-after-accept snapshot restore. `compute_hunks(before, after)` is a line-level diff (common prefix/suffix trim + bounded LCS, `MAX_DIFF_LINES=4000`, large middle → one hunk); `apply_selected(before, hunks, accepted_ids)` rebuilds the file applying only selected hunks — **lossless** (line terminators preserved: accept-all reproduces `after` byte-for-byte, accept-none reproduces `before`). `accept_hunks(ws, &ProposedChange, ids, now, &mut SnapshotStore)` writes through the confined, version-checked `Workspace::write_text` and records an undo snapshot; `SnapshotStore::undo_last(ws)` restores the pre-accept content **only if the file is still what the accept produced** (else `WsError::Conflict`, snapshot kept — a later manual edit is never clobbered, CWE-367). Bounded snapshot memory (count cap + `DEFAULT_SNAPSHOT_BYTES=16 MiB`, CWE-400). Pure `std` + `serde` + `crate::workspace`; **no new dependency**.
- `docs/features/per-hunk-accept-undo.md`: feature page (flow diagram, threat model, API, usage, limitations).
### Changed
- Closes the audit's "accepting a change is whole-file only" and "an accepted agent write cannot be rolled back" gaps. Wiring per-hunk checkboxes and an Undo button into the Tauri Accept dialog lives in `app/src-tauri` (cannot build headless) and is a follow-up; the library behaviour is what is verified here.
- Run (commit 1318ca5): [core edit_hunks unit tests](../HistoryTest/runs/2026-12-20_145434Z_perhunk_1318ca5/RUN.md) — 9 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--per-hunk-edit-acceptance--undo-after-accept-roadmap-d03).
## 2026-12-20 - Supply-chain & CVE diff gate hardening (roadmap D03/P08, audit item #8)
### Added
- `core/src/supply_chain_gate.rs`: `scan_dependencies_against_db(path, text, &AdvisoryDb)` — a data-driven CVE gate that matches a manifest's declared Cargo/npm dependencies against an operator-supplied advisory database. `AdvisoryDb::from_json_verified(bytes, expected_sha256_hex)` loads the DB only after a constant-time SHA-256 digest check (NIST SI-7, CWE-345/CWE-494/CWE-208); `extract_dependencies` reads the `name = "x.y.z"` / `{ version = "…" }` and `"name": "x.y.z"` forms; a small audited SemVer comparator (`<`,`<=`,`>`,`>=`,`=`) matches `vulnerable_ranges`. Fail-closed: an advised package whose version cannot be parsed (range/git/path) is reported *Unverifiable — manual CVE review*, never silently passed (CWE-1035/CWE-937). Advisory `summary` text is control-character-stripped and length-capped before display (CWE-117). Reports only ids present in the DB; invents no CVE/score. **No new dependency** (comparator + hex are std).
- `docs/features/supply-chain-cve-gate.md` and `docs/files/advisory-db.md` (advisory-DB schema, digest pinning, operator change rules).
### Changed
- Hardened `UIDE-SC-02` download-pipe detection. The old two-substring rule (`"curl "`+`"| bash"`) was bypassed by `curl x|bash`, `| sudo bash`, `bash <(curl …)` and `wget -qO- …|sh` (2026-12-19 audit). It now tokenises the pipeline (stripping `sudo`/`env`/path/`-flags`, basenaming absolute-path interpreters) and detects process/command substitution and PowerShell `iex (iwr …)`, while not flagging local pipes (`echo x | bash`). `UIDE-SC-05` now matches any `-----BEGIN … PRIVATE KEY-----` variant; per-line/line-count work is bounded (CWE-400).
- Wiring the gate into the Tauri *Accept and save* dialog and shipping/refreshing the advisory DB are app-side follow-ups (the `core` crate builds headless, the shell does not).
- Run (commit 44db512): [core supply_chain_gate unit tests](../HistoryTest/runs/2026-12-20_144404Z_supply-chain_44db512/RUN.md) — 10 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--supply-chain--cve-diff-gate-hardening-roadmap-d03p08).

## 2026-12-20 - Pre-commit secret & key redaction check (roadmap D02, audit item #6)
### Added
- `core/src/precommit_secret_scan.rs`: scans the staged diff for secrets before a commit and refuses fail-closed. `scan_diff(diff)` is a pure, filesystem-free scanner that reuses `core::secret_redactor` (one source of truth for secret shapes) in two passes per file — per added line (precise line numbers for tokens/JWTs/Bearer/`key=value`) and over the file's whole added block (catches a multi-line PEM private-key block). `guarded_commit(repo, msg, SecretPolicy::Block|AllowWithOverride)` commits only when the scan is clean or the person explicitly overrides after seeing the findings; `scan_repo(repo)` runs the scan alone for the UI. Findings carry path, line, kind(s) and a **masked** preview — never the raw secret (CWE-532/200). No regex (CWE-1333); bounded findings/lines (CWE-400); fail-closed (CWE-693). No new dependency.
- `docs/features/precommit-secret-scan.md`: feature page (data-flow diagram, threat model, usage, limitations).
### Changed
- `core/src/scm.rs`: added read-only `Repo::staged_diff()` (`git diff --cached -U0`, inheriting the module's hooks-off/cleared-env/bounded hardening) and a new `ScmError::SecretsStaged`. This wires the previously-unwired secret/key check into the commit path at the core level; the Source Control commit button calling `guarded_commit` is the app-side follow-up (`app/src-tauri` cannot build in the headless CI container).
- Run (commit 61b5968): [core precommit_secret_scan unit tests](../HistoryTest/runs/2026-12-20_143411Z_precommit_61b5968/RUN.md) — 9 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--pre-commit-secret--key-redaction-check-roadmap-d02).
## 2026-12-20 - Per-workspace lock & multi-window lease (roadmap D01, audit item #12)
### Added
- `core/src/workspace_lock.rs`: a per-workspace, cross-window advisory lease. `acquire(data_dir, root, window_id, pid, now)` claims a folder with `create_new` (O_CREAT|O_EXCL) so two windows cannot both hold it; a second window gets `LockError::Busy { holder_window, pid, age }` while the holder is live, and may take over once the holder stops renewing past `LEASE_TTL_SECS` (30 s). `Lease::renew` keeps it live and returns `Busy` if another window took over (fail closed, CWE-667); `Lease::release` frees it on clean close (ownership-checked). The lease lives in the app `data_dir` (shared across windows), **not** in the workspace, and is named by a hash of the canonical path (`projects::folder_key`) so no path/username/secret is stored (CWE-532/200). Symlinked lease files are refused (CWE-59); reads are bounded (CWE-400); the 128-bit window id comes from the OS CSPRNG (CWE-330); a backwards clock never makes a live lease look stale. Record updates are atomic (temp + rename). Pure `std` + `serde`/`serde_json`/`getrandom` (all existing deps); **no new dependency**.
- `docs/features/workspace-lease.md`: feature page (overview, sequence diagram, threat model, API, usage, limitations).
### Changed
- This closes the audit's "two windows can edit the same folder" gap (lost update, CWE-367). Calling `acquire` on folder-open, `renew` on a timer and `release` on close lives partly in `app/src-tauri` (which cannot build in the headless CI container); that wiring is a follow-up — the library behaviour is what is verified here.
- Run (commit f86f049): [core workspace_lock unit tests](../HistoryTest/runs/2026-12-20_140510Z_workspace-lock_f86f049/RUN.md) — 10 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--per-workspace-lock--multi-window-lease-roadmap-d01).

## 2026-12-20 - Gitignore-aware fast file indexing (roadmap D02, audit item #13)
### Added
- `core/src/file_index.rs`: a gitignore-aware file index for an open workspace. `Gitignore` compiles `.gitignore` files (root and nested) and answers `is_ignored(path, is_dir)` with git's last-match-wins semantics; `build(ws, max_files)` walks the tree once through the `workspace.rs` cap-std handle and returns a bounded, sorted list of the non-ignored files. Supports the documented gitignore(5) subset (comments, blank lines, `!` negation, directory-only `/`, anchoring, basename patterns, `*`/`?`/`[...]` with ranges and `[!..]`, `**`, `\` escaping). No regular-expression engine — glob matching is a linear two-pointer scan and `**` recursion is capped — so a crafted pattern cannot cause catastrophic backtracking (ReDoS, CWE-1333). Hard caps on files, patterns, pattern length and `.gitignore` size (CWE-400/770). `.git` and every ignored subtree are pruned (never read), symlinked directories are never descended (CWE-59), and a `!` inside an ignored directory cannot re-include a file (git parent-exclusion rule). Pure `std` + the in-tree `workspace` module; **no new dependency**.
- `docs/features/gitignore-file-index.md`: feature page (overview, data flow, supported syntax, threat model, usage, limitations).
### Changed
- The index is the intended input for the open-file picker, workspace search scoping and agent context selection, so none of those offer build output, dependency trees or `.gitignore`-excluded local files. Wiring those surfaces to it lands separately (they live partly in `app/src-tauri`, which cannot build in the headless CI container).
- Run (commit 736bf45): [core file_index unit tests](../HistoryTest/runs/2026-12-20_135740Z_file-index_736bf45/RUN.md) — 16 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--gitignore-aware-fast-file-indexing-roadmap-d02).

## 2026-12-20 - Transcript secret & API-key redactor (roadmap D05, audit item #7)
### Added
- `core/src/secret_redactor.rs`: `redact(&str) -> Redaction` masks well-known secret shapes (PEM private keys; GitHub/GitLab/Slack/Google/AWS/OpenAI-style tokens; JWTs; `Bearer` tokens; `key=value` assignments to sensitive key names) with `[REDACTED:<kind>]`, returning per-kind counts. Hand-written linear scanners — **no regex engine, no backtracking** (ReDoS-free, CWE-1333); per-candidate span cap (CWE-400). std only, **no new dependency**.
- `docs/features/transcript-secret-redactor.md`: feature page (shapes table, data flow, threat model, limitations).
### Changed
- `core/src/chats.rs`: `ChatStore::save` now redacts every message (and a caller-supplied title, clamped to 120 chars) **before** writing the transcript to disk, so a key or token pasted into a conversation is not stored in cleartext under the app data folder (CWE-312/CWE-532; NIST SC-28). The live model exchange is unaffected.
- Run (commit b5bea4f): [core secret_redactor + chats redaction tests](../HistoryTest/runs/2026-12-20_134411Z_secret-redactor_b5bea4f/RUN.md) — secret_redactor 13 passed, chats:: 5 passed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--transcript-secret--api-key-redactor-roadmap-d05).
## 2026-12-20 - Tamper-evident activity audit hash chain (roadmap D02, audit item #4)
### Added
- `core/src/audit_chain.rs`: an append-only, SHA-256 hash-chained JSON-lines activity audit log. Each record carries the hash of the record before it over a length-prefixed, domain-separated pre-image, so editing, deleting or reordering any past event breaks the chain and `verify_file`/`verify_records` report how far the intact prefix extends (NIST AU-9/AU-10). `AuditChain::open` verifies an existing file end to end and **fails closed** (`AuditError::BrokenChain`) rather than appending onto tampered history (CWE-345). Labels are validated against control bytes/NUL and length (CWE-117/400/20); only `event`/`kind`/`seq`/`time`/hashes are stored, never paths or secrets (CWE-532/200). Pure std + `sha2`/`serde` (already deps); no new dependency.
- `docs/features/activity-audit-chain.md`: feature page (overview, data flow, threat model, usage, limitations).
### Changed
- This replaces the previous audit sink — a single `eprintln!` in the Tauri shell (`app/src-tauri/src/main.rs`) — with a tamper-evident backing store. The shell's `audit(event, kind)` vocabulary is mirrored as constants so routing the sink through the chain is a one-line change per call site; that wiring lands separately because `app/src-tauri` cannot build in the headless CI container (no WebKit/GTK).
- Run (commit 3fa4324): [core audit_chain unit tests](../HistoryTest/runs/2026-12-20_133125Z_audit-chain_3fa4324/RUN.md) — 10 passed, 0 failed.
### Security
- See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--tamper-evident-activity-audit-hash-chain-roadmap-d02).

## 2026-12-19 - Collaborative-room security audit fixes
### Fixed
- `core/src/stun_collab.rs`: removed `password_sha256` from the published `CollabRoomAdvert` (an unsalted SHA-256 verifier published in open room listings — offline brute force, CWE-916/759/200). Password verification moves host-side; the advert now carries only `password_required` and routes by invite code.
- `core/src/stun_collab.rs`: `probe_stun_binding_udp` binds `0.0.0.0:0` not `127.0.0.1:0`, so a reflexive STUN probe can reach a public server.
- `core/src/collab_session_engine.rs`: `register_shared_endpoint` now does full host-based SSRF validation (reusing `discovery::private_ip`) instead of a two-string substring deny list (CWE-918); per-room `patches`/`chat`/`shared_endpoints` bounded at 1024 (CWE-400).
### Security
- `app/src-tauri/src/uacl_jarvis.rs`: documented the webview self-grant trust-boundary risk (CWE-269/285) as an open item; enforcement must not be wired until grants sit behind a native dialog. See [SECURITY-LOG](SECURITY-LOG.md#2026-12-19--collaborative-room-security-audit-fixes-published-password-hash-stun-bind-endpoint-ssrf-dos-bounds).
### Changed
- Run (commit e0a40b7): [core lib tests](../HistoryTest/runs/2026-12-19_132512Z_collab-security_e0a40b7/RUN.md) — 247 passed, 0 failed, 2 ignored.

## 2026-12-12 - Tauri commands and pages for Dev-Orchestrator, Routing and Codex sandbox (PRC-F-23, F-24, F-25)
### Added
- `app/src-tauri/src/devorch.rs`: commands `devorch_*`, `routing_pages_*`, `codexbox_*`; sidecar stops at app exit. `run.rs`: runner `codex-local`.
- Pages: `DevOrchView.tsx`, `RoutingPagesView.tsx`, `CodexboxPanel.tsx`; three opt-in activity-bar entries (off by default); `lib/devorch.ts`, `lib/routingPages.ts` input checks and `tests/devorch.test.ts`.
### Changed
- Features pages and ROADMAP rows M7, M9/M10, M8/M12: commands and pages built; live runs on a Mac, with the real helper and the real gateway stay PC/HW; Windows sidecar launch stays BUILD.
- Runs (commit 4906953): [core](../HistoryTest/runs/2026-12-12_150329Z_core_4906953/RUN.md) 235 passed, [tauri check](../HistoryTest/runs/2026-12-12_150342Z_tauri-check_4906953/RUN.md) clean, [tauri unit](../HistoryTest/runs/2026-12-12_150344Z_tauri-unit_4906953/RUN.md) 5 passed, [app](../HistoryTest/runs/2026-12-12_150346Z_app-unit_4906953/RUN.md) 19 passed, [tsc](../HistoryTest/runs/2026-12-12_150346Z_tsc-check_4906953/RUN.md) clean.
- The container got GTK/WebKit (`apt-get install libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev`), so `cargo check --locked` of `app/src-tauri` now runs here. The app has no i18n layer, so strings are plain English like the other pages.

## 2026-12-12 - Dev-Orchestrator, Routing pages and Codex/Seatbelt sandbox cores (PRC-F-23, F-24, F-25); I6, I7, X audited (PRC-F-12 to F-14)
### Added
- `core/src/dev_orch.rs`: opt-in Dev-Orchestrator sidecar (pinned program, loopback, locked-down env, per-launch admin key), slot board and "My sandboxes" parsers, release/unblock bodies, sandbox setup command lines. [features/ide-dev-orchestrator.md](features/ide-dev-orchestrator.md)
- `core/src/routing_pages.rs`: typed routing setup with the gateway's validation, three presets, check, save and dry-run calls and parsers. [features/ide-routing-pages.md](features/ide-routing-pages.md)
- `core/src/codexbox.rs`: opt-in macOS Seatbelt profile and `sandbox-exec` runner, pinned `p2p-codexbox-linux` runner ("Codex sandbox on this computer"), remote Codex backend choice for the flow settings. [features/codex-local-sandbox.md](features/codex-local-sandbox.md)
### Changed
- `core/src/localbox.rs`: `find_program` and `restrict` are `pub(crate)` for the new runner. ROADMAP: new rows M7, M9/M10 IDE, M8/M12; I8g lists the X VSCodium run.
- I6, I7 and X audited: built; only PC checks remain (I8g). No code change needed.
- Not done (BUILD/PC/HW): Tauri commands and pages (no GTK/WebKit in the cloud container), live runs on a Mac, with the real helper and the real gateway.
- Runs (commit 82ce609): [core](../HistoryTest/runs/2026-12-12_144507Z_core_82ce609/RUN.md) 235 passed (213 before), [app](../HistoryTest/runs/2026-12-12_144527Z_app-unit_82ce609/RUN.md) 8 passed, [extension](../HistoryTest/runs/2026-12-12_144527Z_vscode-extension_82ce609/RUN.md) 64 passed, [tsc](../HistoryTest/runs/2026-12-12_144528Z_tsc-check_82ce609/RUN.md) clean.

## 2026-12-08 - Distribution profiles; private master IDE started (I9 / G-12)
### Added
- `app/src-tauri/profile/profile.json` (`p2p-ide-profile/v1`, empty in the public build) and `core/src/profile.rs`; Tauri `profile_get`; Settings → Move settings → **This build** box (name, links as text, **Use this build's preset** through the import preview). `core/examples/check_profile.rs`. Pages: [features/distribution-profile.md](features/distribution-profile.md), [files/ide-profile-v1.md](files/ide-profile-v1.md).
### Changed
- I9 / G-12 Partial: the owner asked for the private version; P2P-AI-Private builds it from this repository at a pinned commit plus a generated profile (no fork; private main 4c4c638).
- Runs: [core](../HistoryTest/runs/2026-12-08_111311Z_core_6e09e26/RUN.md) 220 passed, [UI smoke](../HistoryTest/runs/2026-12-08_111325Z_ui-smoke_6e09e26/RUN.md) 168 passed, [Tauri check](../HistoryTest/runs/2026-12-08_111325Z_tauri-check_6e09e26/RUN.md).

## 2026-12-08 - Which engine served each answer (HX-12 / I8a done); G-19 done
### Added
- The chat footer (app) and the VS Code chat view show "served by NEXUS Proxy" / "Ollama" / "NEXUS Runtime (native)" from the gateway's `served_model_engine` (P2P-AI 8e9c2a05); a tools turn lists each distinct engine. Engine kinds only, allow-listed. Page: [features/engine-routing.md](features/engine-routing.md).
### Changed
- Owner goals G-07, G-16 (I8a) and G-19 (I8f, `p2pai mission` in P2P-AI 8e9c2a05) are Done.
- Runs: [core](../HistoryTest/runs/2026-12-08_110459Z_core_7c5657f/RUN.md) 209 passed, [UI smoke](../HistoryTest/runs/2026-12-08_110523Z_ui-smoke_7c5657f/RUN.md) 166 passed, [extension](../HistoryTest/runs/2026-12-08_110552Z_vscode-extension_7c5657f/RUN.md) 64 passed.

## 2026-12-08 - G-20 done: the private studio imports the IDE export
### Changed
- Owner goal G-20 is Done: P2P-AI-Private Boards can import the IDE's "Share with NEXUS Develop" file with the same `it_` ids (private main f8fed64; tests archived in that repo, HistoryTest/runs/2026-12-08_105210Z_web-boards_f8fed64). [develop-parity-contract.md](features/develop-parity-contract.md) updated.

## 2026-12-08 - The agent can use read-only NEXUS tools (HX-17 done)
### Added
- Chat bar **NEXUS** toggle (off by default): with Tools on, the agent is offered the local NEXUS Proxy's read-only MCP-NX tools. Every call shows a "NEXUS tool request" card with the tool id and arguments; nothing runs before **Allow tool**. Calls go through NEXUS `POST /nexus/tools/execute`, so NEXUS policy, approvals and guardrail still apply. Page: [features/mcp-nx-tools.md](features/mcp-nx-tools.md).
- Runs: [core](../HistoryTest/runs/2026-12-08_094022Z_core_7309812/RUN.md) 207 passed, [real proxy](../HistoryTest/runs/2026-12-08_094042Z_mcp-nx-real_7309812/RUN.md) list 3/3 + execute, [UI smoke](../HistoryTest/runs/2026-12-08_094044Z_ui-smoke_7309812/RUN.md) 164 passed, [Tauri check](../HistoryTest/runs/2026-12-08_094040Z_tauri-check_7309812/RUN.md).

## 2026-12-08 - MCP tools in NEXUS Proxy, read-only list (HX-17)
### Added
- **Network → NEXUS Engine → MCP tools in NEXUS Proxy**: lists the MCP-NX tool catalogue of the local NEXUS Proxy (server, tool, purpose, class, parameter names) with a class filter. Read only; nothing runs. Needs nexus-engine e79c9bb3+ with `NEXUS_MCP_NX=1`. Page: [features/mcp-nx-tools.md](features/mcp-nx-tools.md).
- `scripts/mcp_tools_e2e.sh`: real proxy check.
- Runs: [core](../HistoryTest/runs/2026-12-08_093308Z_core_5a1c336/RUN.md) 201 passed, [real proxy](../HistoryTest/runs/2026-12-08_093330Z_mcp-nx-real_5a1c336/RUN.md) 3/3, [UI smoke](../HistoryTest/runs/2026-12-08_093331Z_ui-smoke_5a1c336/RUN.md) 161 passed.

## 2026-12-08 - Licence receipts on tools turns and in the VS Code extension (I8b)
### Added
- Agent (tools) turns now show the served model licence in the chat footer. A turn lists every distinct licence its steps were served under (at most 8), since a swarm gateway may serve steps from different nodes (`TurnEnd.licences` in core and the extension).
- The VS Code extension reads the receipt headers on plain and tools answers and shows them under the messages, as text.
- Runs: [core](../HistoryTest/runs/2026-12-08_092309Z_core_cded9fb/RUN.md) 195 passed, [UI smoke](../HistoryTest/runs/2026-12-08_092423Z_ui-smoke_cded9fb/RUN.md) 159 passed, [extension](../HistoryTest/runs/2026-12-08_092614Z_vscode-extension_f9e9394/RUN.md) 63 passed, [extension view](../HistoryTest/runs/2026-12-08_092615Z_vscode-extension-view_f9e9394/RUN.md) pass.

## 2026-12-08 - Dependency audit refresh (HX-18)
### Security
- RustSec and npm audits re-run after the HX batch: no vulnerabilities. Removed the picomatch npm audit exception (GHSA-fc5q-39xc-vjpf was withdrawn upstream). Run: [HistoryTest/runs/2026-12-08_092043Z_security-audit_0c6ad12](../HistoryTest/runs/2026-12-08_092043Z_security-audit_0c6ad12/RUN.md).

## 2026-12-08 - Fit prediction beside the context ring (HX-13 done)

### Added
- "· fits / tight / won't fit" next to the Chat context ring for local NEXUS Runtime models, from NEXUS
  `GET /v1/nexus/fit` (nexus-engine cfc4d35e, `NEXUS_FIT_ROUTE=1`): `context::parse_fit`, `Client::nexus_fit`, Tauri
  `chat_fit`. Real check script `scripts/nexus_fit_e2e.sh`.
- Evidence: [`2026-12-08_085143Z_context-ring_5b7ef6d`](../HistoryTest/runs/2026-12-08_085143Z_context-ring_5b7ef6d/RUN.md), [`2026-12-08_085201Z_ui-smoke_5b7ef6d`](../HistoryTest/runs/2026-12-08_085201Z_ui-smoke_5b7ef6d/RUN.md), [`2026-12-08_085647Z_nexus-fit_cacc3a1`](../HistoryTest/runs/2026-12-08_085647Z_nexus-fit_cacc3a1/RUN.md).

## 2026-12-08 - Allowed model licences for the linked project (HX-9 / I8b done)

### Added
- **Missions → Allowed model licences**: read-only view of the project's accepted licences, required properties, uses
  and unknown policy from P2P-AI `GET /v1/projects/{id}/licence` (58df9f76). `core/src/licence.rs` `project_view`,
  Tauri `project_licence`, `ProjectLicencePanel.tsx`; real-gateway check `scripts/project_licence_e2e.sh`.
- Refusal code `licence_unresolved` (503) in Rust and the VS Code extension (shared vectors); gateway API errors now map
  licence codes too.
- Evidence: [`2026-12-08_082118Z_licence_cb21eb9`](../HistoryTest/runs/2026-12-08_082118Z_licence_cb21eb9/RUN.md), [`2026-12-08_082130Z_licence-gateway_cb21eb9`](../HistoryTest/runs/2026-12-08_082130Z_licence-gateway_cb21eb9/RUN.md), [`2026-12-08_082129Z_vscode-extension_cb21eb9`](../HistoryTest/runs/2026-12-08_082129Z_vscode-extension_cb21eb9/RUN.md), [`2026-12-08_082136Z_ui-smoke_cb21eb9`](../HistoryTest/runs/2026-12-08_082136Z_ui-smoke_cb21eb9/RUN.md).

## 2026-12-08 - Settings share codes (HX-16 part 2)

### Added
- **Make a share code / Open code / Revoke** in Move settings: the settings bundle, end-to-end encrypted, stored on
  the active P2P-AI gateway's settings-share relay for one use and one day (`core/src/settings_share.rs`,
  `Client::share_put/get/delete`). Envelope and code compatible with NEXUS. `ring` 0.17.14 is now a direct
  dependency of core (already in the lockfile). Check scripts: [commands/settings-share-checks.md](commands/settings-share-checks.md).
- Evidence: [`2026-12-08_080153Z_settings-share_3a0229b`](../HistoryTest/runs/2026-12-08_080153Z_settings-share_3a0229b/RUN.md), [`2026-12-08_080205Z_settings-share-relay_3a0229b`](../HistoryTest/runs/2026-12-08_080205Z_settings-share-relay_3a0229b/RUN.md), [`2026-12-08_080205Z_settings-envelope-xcheck_3a0229b`](../HistoryTest/runs/2026-12-08_080205Z_settings-envelope-xcheck_3a0229b/RUN.md), [`2026-12-08_080210Z_ui-smoke_3a0229b`](../HistoryTest/runs/2026-12-08_080210Z_ui-smoke_3a0229b/RUN.md), [`2026-12-08_080238Z_security-sca_3a0229b`](../HistoryTest/runs/2026-12-08_080238Z_security-sca_3a0229b/RUN.md).

## 2026-12-08 - Move settings: export and import (HX-16, part 1)

### Added
- Gateways side bar **Move settings**: export gateways (no keys), routing choices and Open VSX ids to a JSON file;
  import with preview, adds gateways without keys. Pages: [features/settings-export.md](features/settings-export.md),
  [files/ide-settings-v1.md](files/ide-settings-v1.md). Share codes not built yet.
- Evidence: [`2026-12-08_075529Z_settings-io_92179f9`](../HistoryTest/runs/2026-12-08_075529Z_settings-io_92179f9/RUN.md), [`2026-12-08_075545Z_ui-smoke_92179f9`](../HistoryTest/runs/2026-12-08_075545Z_ui-smoke_92179f9/RUN.md).

## 2026-12-08 - Explain this folder (HX-19)

### Added
- Chat button that drafts an "explain this project" message from a local overview (languages, folders, manifests,
  docs layout, README excerpt); nothing is sent until Send. Page: [features/explain-folder.md](features/explain-folder.md).
- Evidence: [`2026-12-08_075125Z_folder-explain_f510371`](../HistoryTest/runs/2026-12-08_075125Z_folder-explain_f510371/RUN.md), [`2026-12-08_075141Z_ui-smoke_f510371`](../HistoryTest/runs/2026-12-08_075141Z_ui-smoke_f510371/RUN.md).

## 2026-12-08 - Develop parity contract closed (I8e, G-20)

### Changed
- NEXUS Develop now imports the IDE's export (`boardImport`, nexus-engine main 70935931). Contract page, ROADMAP I8e,
  plan HX-2 and owner goal G-20 updated (G-20 stays Partial only for the private studio side).

## 2026-12-08 - Chat context ring (HX-13)

### Added
- Ring beside the model picker: the model's context window from the gateway's `POST /api/show` and an estimate of
  how much the chat and draft use (`core/src/context.rs`, `Client::context_window`, command `chat_context_window`,
  `ContextRing.tsx`). Page: [features/context-ring.md](features/context-ring.md). Fit prediction not built yet.
- Evidence: [`2026-12-08_074725Z_context-ring_3c76ad8`](../HistoryTest/runs/2026-12-08_074725Z_context-ring_3c76ad8/RUN.md), [`2026-12-08_074741Z_ui-smoke_3c76ad8`](../HistoryTest/runs/2026-12-08_074741Z_ui-smoke_3c76ad8/RUN.md).

## 2026-12-08 - NEXUS node status: what this computer shares (HX-14, HX-15)

### Added
- Read-only panel *What this computer shares* under the NEXUS Engine card: peer-swarm state, peers, swarms and
  network-training subscriptions from the local NEXUS Runtime (`core/src/nexus_node.rs`, command
  `nexus_node_status`, `NexusNodePanel.tsx`). GET only; no switches. Page: [features/nexus-node-status.md](features/nexus-node-status.md).
- Evidence: [`2026-12-08_074321Z_nexus-node_81a0456`](../HistoryTest/runs/2026-12-08_074321Z_nexus-node_81a0456/RUN.md), [`2026-12-08_074332Z_ui-smoke_81a0456`](../HistoryTest/runs/2026-12-08_074332Z_ui-smoke_81a0456/RUN.md).

## 2026-12-08 - Agent workspace credits ledger (HX-11)

### Added
- Board actions `creditAdd` (model entries unconfirmed), `creditConfirm`, `creditRemove` (person); `credits` field
  (older boards load with none). Credits section in the Agent workspace.
- Evidence: [`2026-12-08_073845Z_ade-board_61ec8bf`](../HistoryTest/runs/2026-12-08_073845Z_ade-board_61ec8bf/RUN.md), [`2026-12-08_073845Z_ui-smoke_61ec8bf`](../HistoryTest/runs/2026-12-08_073845Z_ui-smoke_61ec8bf/RUN.md).

## 2026-12-08 - CREDITS.md

### Added
- `CREDITS.md`: every inspiration of the hybrid IDE + ADE with licence notes (VS Code, VSCodium, Open VSX, Claude
  Code / desktop, NEXUS Develop, Hermes Agent Kanban, FocusQueue, OpenClaw, Codex, OpenCode, Antigravity); NOTICE
  points to it.

## 2026-12-08 - Security: serde_json 1.0.157 (RUSTSEC-2026-0649, -0650), pin-project-lite 0.2.19

### Security
- `serde_json` 1.0.154 -> 1.0.157 in `core` and the Tauri shell: fixes stack overflow when parsing untrusted `Value`
  input (RUSTSEC-2026-0650) and skipped validation for `RawValue` from a map (RUSTSEC-2026-0649). The IDE parses
  gateway, registry and board JSON, so the first applies.
- Yanked `pin-project-lite` 0.2.17 -> 0.2.19 (AUD-IDE-02, partial).

## 2026-12-08 - Extensions: category browse, folder suggestions, install from .vsix (HX-7, HX-8)

### Added
- `ext_detail::browse` (category, sort, pages of 20) and `ext_detail::recommend` (offline, from file types); Tauri
  `ext_browse`, `ext_recommend`; Category/Sort selects, **More results** and "For this folder" chips.
- `ExtStore::install_local` + Tauri `ext_install_local` (OS file dialog): same checks as a registry install, marked
  `local` / "from file, not verified"; code extensions need **I trust this file to run code**.

### Changed
- `ExtStore::install` now shares its manifest check and unpack with `install_local` (`place`); behaviour unchanged.
- Evidence: [`core`](../HistoryTest/runs/2026-12-08_072924Z_core_a055104/RUN.md),
  [`ui-smoke`](../HistoryTest/runs/2026-12-08_072939Z_ui-smoke_a055104/RUN.md),
  [`openvsx-live`](../HistoryTest/runs/2026-12-08_073007Z_openvsx-live_a055104/RUN.md) (live API shape check).

## 2026-12-08 - Run Agent workspace checks (HX-10)

### Added
- Tauri `ade_check_run`: runs an approved check on the runner chosen in Run and test and records pass or fail; the
  Agent workspace shows **Run (…)** on approved checks. `checkRecord` accepts the digest of the command that ran and
  refuses a stale one.
- Evidence: [`2026-12-08_072448Z_ade-board_523ae45`](../HistoryTest/runs/2026-12-08_072448Z_ade-board_523ae45/RUN.md), [`2026-12-08_072449Z_ui-smoke_523ae45`](../HistoryTest/runs/2026-12-08_072449Z_ui-smoke_523ae45/RUN.md).

## 2026-12-08 - Develop parity: shared ids with NEXUS Develop (I8e, IDE side)

### Added
- `ade::export_develop` / `ade::id_from_develop`, Tauri `ade_export_develop`, "Share with NEXUS Develop" in the Agent
  workspace: Develop-shaped records with `it_`/`ck_`/`nt_` + the same 16 hex ids; approvals never exported.
- Docs: `features/develop-parity-contract.md`.

### Fixed
- The board docs and module header claimed "same field names" as Develop; they now describe the actual one-to-one
  mapping (camelCase, `focus`→`now`, `body`→`detail`).
- Evidence: [`2026-12-08_072231Z_ade-board_79f804a`](../HistoryTest/runs/2026-12-08_072231Z_ade-board_79f804a/RUN.md), [`2026-12-08_072231Z_ui-smoke_79f804a`](../HistoryTest/runs/2026-12-08_072231Z_ui-smoke_79f804a/RUN.md).

## 2026-12-08 - Licence refusals and model-licence receipts (I8b, partial)

### Added
- `core/src/licence.rs` and `vscode-extension/src/gateway/licence.ts` with shared cases `core/tests/vectors/licence.json`:
  the gateway's licence refusal codes become actionable messages; `X-P2P-Model-License` / `X-P2P-License-Obligations`
  become an allow-listed receipt (`StreamEnd.licence`).
- App chat footer shows "model licence … · obligations" after a plain chat answer.
- Docs: `features/licence-awareness.md`.

### Changed
- A 403 `licence_conflict` is no longer shown as "the gateway refused the key"; a 503 licence refusal is no longer a bare
  "HTTP 503" (app and VS Code extension).
- Evidence: [`core`](../HistoryTest/runs/2026-12-08_071908Z_core_42eec38/RUN.md),
  [`vscode-extension`](../HistoryTest/runs/2026-12-08_071922Z_vscode-extension_42eec38/RUN.md),
  [`ui-smoke`](../HistoryTest/runs/2026-12-08_071923Z_ui-smoke_42eec38/RUN.md) (working tree of the commit after 42eec38).

## 2026-12-08 - Agent workspace view (opt-in), model reply blocks, extension detail panel (HX-3, HX-4, HX-6)

### Added
- Agent workspace view (`AgentWorkspaceView.tsx`), off by default: focus / queue / review / done, checks with
  approve and record, notes, person-only instructions. Tauri commands `ade_get`, `ade_act`, `ade_apply_reply`,
  `ext_detail` (`app/src-tauri/src/ade.rs`); `Workspace::key()` names the board file.
- Agent chat: "Apply to Agent workspace" under a reply with ```ade blocks; applied as the model actor only.
- Extensions view: (i) Details per search result (`ExtDetailPanel.tsx`): licence, publisher, rating, categories,
  dependencies, links as text.
- `ade::model_blocks` (8 blocks, 8 KiB each) and its test; UI smoke checks for all of the above (140 pass).
- Evidence: [`2026-12-08_071351Z_ade-board_ea1b5fb`](../HistoryTest/runs/2026-12-08_071351Z_ade-board_ea1b5fb/RUN.md),
  [`2026-12-08_071351Z_ui-smoke_ea1b5fb`](../HistoryTest/runs/2026-12-08_071351Z_ui-smoke_ea1b5fb/RUN.md)
  (working tree of the commit after ea1b5fb).

## 2026-12-08 - Hybrid IDE + ADE: plan, agent-workspace board, extension detail record

### Added
- `docs/roadmap/HYBRID-IDE-ADE-PLAN.md`: inventory of open items, brainstorm (Develop tab, P2P-AI network features,
  NEXUS runtime, Open VSX display), inspirations with licence notes, HX-1..HX-20 task table, PC pass list.
- `core/src/ade.rs` (opt-in): per-workspace board with person/model actors and evidence-based completion; 7 tests.
- `core/src/ext_detail.rs` (opt-in): Open VSX detail record (licence, rating, links, dependencies) as capped text; 3 tests.
- Docs: `features/ade-board.md`. Evidence: [`HistoryTest/runs/2026-12-08_061202Z_ade-board_c5f8218`](../HistoryTest/runs/2026-12-08_061202Z_ade-board_c5f8218/RUN.md).

## 2026-12-07 - Project memory and settings copied into the repository

### Added
- `docs/project-memory/`: Markdown copy of the NexusEngine Claude project's memory (index + 44 topic files),
  its configured instructions and the owner's standing workflow rules, with a per-repo README and a SHA-256
  `manifest.json` (schema `nexus-project-memory/v1`). Redacted public copy (rules R01..R08).
- `scripts/sync_project_memory.py` (refresh + `check`) and `scripts/test_sync_project_memory.py` (7 security tests);
  the same two files are in all six project repositories. Evidence: [`HistoryTest/runs/2026-12-07_043753Z_project-memory_ec400da`](../HistoryTest/runs/2026-12-07_043753Z_project-memory_ec400da/RUN.md).
- Docs: [`features/project-memory-snapshot.md`](features/project-memory-snapshot.md), [`commands/sync-project-memory.md`](commands/sync-project-memory.md).

## 2026-12-05 - Tool lane before a mission (I8c), plan-and-log view (I8d), agent-loop contract (I8f)

### Added
- `core/src/long_run.rs` with shared cases `core/tests/vectors/long_runs.json` and the twin
  `vscode-extension/src/missions/longRun.ts` (+ `tests/longRun.test.ts`): tool lane from
  `GET /v1/projects/{id}/workspace/tools`, mission start rule, plan view, event pages after a cursor.
- Tauri commands `mission_tool_plan`, `mission_plan`, `mission_events`; `mission_start` takes an optional
  per-mission `confirm_public_sandbox`. Missions view: tool-lane note with "Find a gateway that runs tools", the
  confirmation tick box, and "Plan and log" per mission (`LongRunPanel.tsx`).
- Docs: `features/long-runs.md`, `features/agent-loop-contract.md`.

### Changed
- An Autopilot mission is no longer started where the gateway lists no available command tool for the project (Tauri
  app and VS Code extension); a gateway that does not answer the listing keeps the old behaviour.

## 2026-12-05 - Engine and route choice for P2P-AI gateways (I8a), embedding contract (I8h), HistoryTest restore (AUD-IDE-03)

### Added
- **I8a** ([features/engine-routing.md](features/engine-routing.md)): optional per-gateway `X-P2P-Engine-Policy`
  and `X-P2P-Route` for chat, with the P2P-AI gateway's allow-lists and grammar (`core/src/routing.rs`,
  `vscode-extension/src/gateway/routing.ts`, shared cases `core/tests/vectors/routing.json`). Default: nothing sent.
  Tauri: **Gateways -> Routing** (`RoutingPanel.tsx`, commands `routing_get` / `routing_set`, `routing.json` in the app
  data folder) and a read-only label in the chat status line. VS Code: **P2P-AI: Set Gateway Routing** and a label
  in the chat header. The gateway's routing refusals (HTTP 400) become fixed messages.
- **I8h** [features/embedding-contract.md](features/embedding-contract.md): how the NEXUS desktop's IDE/ADE tab can
  host the IDE later.

### Fixed
- **AUD-IDE-03:** 16 HistoryTest runs whose files `e0494cc` rewrote to LF verify again: recorded bytes restored
  from `e0494cc^`, kept byte-exact with per-file `-text` rules in `.gitattributes`, dated NOTES.md in each run.

### Test evidence
- Core: `HistoryTest/runs/2026-12-05_150048Z_core_0efd22b` (151 passed, 0 failed, 4 ignored).
- App: `HistoryTest/runs/2026-12-05_150108Z_webview_0efd22b` (type check, 8 tests, build, Tauri shell build: pass).
- Extension: `HistoryTest/runs/2026-12-05_150115Z_vscode-ext_0efd22b` (53 tests, build: pass).

## 2026-12-05 - Universal roadmap with totals (UR-1)

### Added
- `docs/roadmap/UNIVERSAL-ROADMAP.md` with generated totals and checklist; `docs/roadmap/OWNER-GOALS-2026-12-05.md`
  (the 2026-12-05 owner goals that touch the IDE); `scripts/universal_roadmap_inventory.py` (same file as P2P-AI)
  and its tests.
- Roadmap: I8h (embeddable for the NEXUS desktop's reserved IDE/ADE tab) and I9 (private fork, deferred).

## 2026-12-05 - Security and source audit

### Added
- [security-audit-2026-12-05.md](security-audit-2026-12-05.md): scans and manual review; findings AUD-IDE-01..02.

### Fixed
- `dompurify` raised from 3.4.18 to 3.5.1 (dependency and override) for GHSA-hrxw-jjj6-2g2j (AUD-IDE-01). Evidence: `HistoryTest/runs/2026-12-05_143946Z_security-audit_69b1cb7`.

## 2026-12-01 - Advert fields for Dev-Orchestrators and sandbox OSes (P2P-AI ADR-039 M0)

### Changed
- **Public gateways** ([features/public-gateways.md](features/public-gateways.md)): the advert verifier accepts P2P-AI's
  new optional signed fields with the protocol's strict rules: `offers.sandbox_os` (1-4 of linux, windows, mac,
  universal), `role` (`gateway` | `dev-orchestrator`) and `open_slots` (13 capped slot counts, only for a
  dev-orchestrator). `Advert` gains `sandbox_os` and `dev_orchestrator`. A Dev-Orchestrator record never has
  `client_access`, so the public list leaves it out (`not_for_users`). Shared vectors refreshed
  ([files/discovery-vectors.md](files/discovery-vectors.md)).

## 2026-12-01 - Gateways that run tools or pin their certificate are listed again; NEXUS Engine and P2P-AI credited

### Security
- `ed25519-dalek` 2.2.0 → 3.0.0 in `core` (both lockfiles), which moves `curve25519-dalek` 4.1.3 → 5.1.0
  (RUSTSEC-2026-0620, published 2026-11-29, found by the PC's `local-ci/supply-chain` `cargo audit`). Also drops
  `pkcs8`, `der`, `spki`, `const-oid`, `base64ct` and `rand_core` 0.6 from the shell's tree. The advert verifier's code
  is unchanged.

### Fixed
- **Public gateways** ([features/public-gateways.md](features/public-gateways.md)): the advert verifier refused every
  advert carrying P2P-AI's new signed fields `offers` or `tls_pin_sha256` (P2P-AI ADR-037, 2026-12-01) with
  `bad_shape`. It now accepts exactly their documented shapes, keeps refusing every other shape, and shows **Runs
  tools** for a gateway whose advert says `offers.sandbox`. `core/tests/vectors/discovery-vectors.json` is refreshed
  from P2P-AI main `e655253f` (adds `advert_offers`, `advert_offers_refused`, `advert_tls_pin`,
  `advert_tls_pin_refused`).

### Added
- `NOTICE` credits NEXUS Engine (cite it with its `CITATION.cff`) and P2P-AI.

## 2026-11-23 - Click-through fixes: text tool calls, Run and test runners, Missions on plain endpoints

### Security
- `cookie` 0.18.2 → 0.18.3 in the desktop shell's lockfile (RUSTSEC-2026-0594, published today; caught by the local supply-chain check). See SECURITY-LOG.

### Fixed
- **Tool calls written as text** ([features/agent-tools.md](features/agent-tools.md)): with Tools on, qwen2.5-coder through Ollama answers with the call as plain JSON text (`{"name": "read_file", "arguments": {...}}`). The agent turn (`core/src/agent.rs`, `text_tool_calls`) now reads such a reply as the call when the whole reply is the call and names an offered tool, so the turn goes on instead of showing JSON. A new `retract` agent event then takes the streamed JSON back off the screen, so only the tool line shows.
- **Run and test runner list** ([features/run-and-test.md](features/run-and-test.md)): the view stays mounted when hidden and kept "add a gateway in the Gateways view first" after a gateway was saved. It now reads the runner list each time it is shown and when the active gateway changes.
- **Missions on a plain model endpoint** ([features/missions.md](features/missions.md)): a hand-added Ollama (or other OpenAI-compatible) endpoint was offered "Link this folder to a project". `mission_project` now asks `GET /v1/experimental` once when the folder is not linked; a 404 sets `no_projects` and the view says the endpoint can only chat.

### Security
- See SECURITY-LOG 2026-11-23 (text tool calls).

## 2026-11-23 - HistoryTest images keep their bytes

### Fixed
- `.gitattributes`: images, PDFs and archives under `HistoryTest/` are now `binary`. The `HistoryTest/** text eol=lf` rule had marked them as text, so git showed `runs/2026-11-23_031839Z_ui_ffb62c3/artifacts/ui-smoke-accounts.png` as changed in every clone, and committing it would have rewritten its CR LF bytes and broken the image and its manifest SHA-256.
- `HistoryTest/INDEX.csv` regenerated with `history_test.py index`: an earlier merge of IDE #27 into #28 kept both sides by hand, and the rows were out of order.

## 2026-11-23 - NEXUS Engine support and account/gateway UX fixes

### Added
- **NEXUS Engine on this computer** ([features/nexus-engine.md](features/nexus-engine.md)): discover and connect local **NEXUS Proxy** (`127.0.0.1:11435`, Agent chat with tools + Context Packer + Data Airlock) and **NEXUS Runtime** (`127.0.0.1:11436`, native `.nexus` chat) without an API key or the `INSECURE — DEV ONLY` label.
- Core module [`core/src/nexus.rs`](../core/src/nexus.rs), `Kind::Nexus` and `GatewayStore::save_nexus` in [`core/src/gateways.rs`](../core/src/gateways.rs), keyless loopback-only `Client::new` in [`core/src/client.rs`](../core/src/client.rs), Tauri commands `nexus_status` and `nexus_connect` in [`app/src-tauri/src/net.rs`](../app/src-tauri/src/net.rs), UI component [`NexusConnect.tsx`](../app/src/components/NexusConnect.tsx), and VS Code extension command **P2P-AI: Connect NEXUS Engine** (`p2pAi.connectNexus`, [`vscode-extension/src/nexus.ts`](../vscode-extension/src/nexus.ts)).
- Live E2E test suite [`core/tests/nexus_engine.rs`](../core/tests/nexus_engine.rs) and runner [`scripts/live_nexus_e2e.py`](../scripts/live_nexus_e2e.py) ([commands/live-nexus-e2e.md](commands/live-nexus-e2e.md)).

### Fixed
- **Account-linked gateways in Chat & Missions**: `ChatView.tsx` and `MissionsView.tsx` previously gated on `gateway.has_key`, blocking gateways linked to a P2P-AI account (`gateway.account !== null`) when no API key is saved; both now accept account-linked gateways and load models/projects without requesting an API key.
- **Missions view for local engines & Status bar wording**: Missions displays clear local-engine guidance for `TandemForge` and `NEXUS Engine` instead of failing on `/v1/projects`, and `StatusBar.tsx` / `docs/user-guide.md` no longer carry stale Phase I3 / Node-host placeholder wording.

### Security
- See SECURITY-LOG 2026-11-23 (NEXUS Engine keyless loopback bounds).

### Tests
- Core [`2026-11-23_114345Z_core_dc07c54`](../HistoryTest/runs/2026-11-23_114345Z_core_dc07c54/RUN.md), Live NEXUS E2E [`2026-11-23_114348Z_live-nexus_dc07c54`](../HistoryTest/runs/2026-11-23_114348Z_live-nexus_dc07c54/RUN.md), Shell [`2026-11-23_114353Z_shell_dc07c54`](../HistoryTest/runs/2026-11-23_114353Z_shell_dc07c54/RUN.md), UI smoke [`2026-11-23_114250Z_ui_dc07c54`](../HistoryTest/runs/2026-11-23_114250Z_ui_dc07c54/RUN.md), App unit [`2026-11-23_114425Z_app-unit_dc07c54`](../HistoryTest/runs/2026-11-23_114425Z_app-unit_dc07c54/RUN.md), VS Code ext [`2026-11-23_114356Z_vscode-ext-unit_dc07c54`](../HistoryTest/runs/2026-11-23_114356Z_vscode-ext-unit_dc07c54/RUN.md), Security scan [`2026-11-23_114426Z_security-scan_dc07c54`](../HistoryTest/runs/2026-11-23_114426Z_security-scan_dc07c54/RUN.md).

## 2026-11-23 - Agent commits in the Source Control view

### Added
- **From the agent** in the Source Control view ([features/agent-commits.md](features/agent-commits.md)): commits an agent asked for with the gateway's `git_commit` mode `local`. You see the message and the diff, then click Commit (applied and committed in the open folder with your own git identity) or Reject; the gateway is told the outcome once.
- Core `scm::check_patch` and `Repo::apply_checkpoint`; `projects::checkpoint_view`; shell `agent_commits.rs` with four commands; view `AgentCommits.tsx`.

### Security
- See SECURITY-LOG 2026-11-23.

### Tests
- First cloud try of the core tests, 2 failures fixed: [2026-11-23_040711Z_ide-core_d834367](../HistoryTest/runs/2026-11-23_040711Z_ide-core_d834367/RUN.md). PC runs: see the feature page.
## 2026-11-23 - VS Code extension: sign in with a P2P-AI account (A3)

### Added
- Extension commands **P2P-AI: Sign in with a P2P-AI account**, **Change account password**, **Sign out of a P2P-AI account**, **Use a P2P-AI account for a gateway** and **Use a key for a gateway**. The same sign-in as the IDE (system browser, PKCE S256, one-time loopback address, `iss` check), with the extension's own client id `p2p-ai-ide`. Extension version 0.4.0. Page: [features/account-sign-in.md](features/account-sign-in.md#vs-code-and-vscodium-extension).
- New `vscode-extension/src/accounts.ts` (a port of `core/src/accounts.rs` with the same messages) and `vscode-extension/tests/accounts.test.ts` (9 tests against a fake account service and a fake browser).
- `.gitattributes`: HistoryTest files stay LF on every checkout, so Windows clones keep the manifest chain intact.

### Changed
- A saved gateway can carry an `account` link. Chat and Missions ask for a fresh account token before each request; the key field is not used while linked.

Test evidence (Windows PC): HistoryTest `2026-11-23_035759Z_vscode-ext-check_9243fa4` (tsc: 0 errors), `2026-11-23_035800Z_vscode-ext-unit_9243fa4` (44 of 44, including the 9 accounts tests). `2026-11-23_035621Z` and `2026-11-23_035628Z` are kept but marked invalid: the clone used `core.autocrlf=true`, which changed the hashed bytes.

## 2026-11-23 - Accounts: sign in to gateways with a P2P-AI account (ADR-030 phase A3)

### Added
- **P2P-AI accounts** panel in the Gateways side bar: sign in at an account service in the system browser (OAuth for native apps with PKCE S256 and a one-time loopback address, RFC 8252 and RFC 7636), see who is signed in, replace an operator-made one-time password, and sign out (the session at the account service ends too). Page: [features/account-sign-in.md](features/account-sign-in.md).
- Each gateway card can **Use account** (account service plus the gateway's account id) instead of a pasted key, and **Use key instead** to go back. Gateway tokens are fetched, cached in memory and renewed by the app; nothing changes for chat, runs or missions.
- New core module `core/src/accounts.rs`; shell commands `accounts_list`, `account_sign_in`, `account_sign_in_cancel`, `account_sign_out`, `account_change_password` and `gateway_set_account` (`app/src-tauri/src/account.rs`).
- `core/examples/live_accounts.rs` and `scripts/live_accounts_e2e.mjs`: the sign-in checked against a real account service and a real Go gateway in Chromium ([commands/live-accounts-e2e.md](commands/live-accounts-e2e.md)).

### Changed
- `gateways.json` entries can carry an `account` link; `accounts.json` lists remembered account services ([files/app-data.md](files/app-data.md)). The OS keychain has a second service, `org.p2p-ai.ide.account`, for refresh tokens.

Test evidence: HistoryTest `2026-11-23_031826Z_core_ffb62c3` (core 134 passed), `2026-11-23_031839Z_ui_ffb62c3` (UI smoke 126 of 126), `2026-11-23_031903Z_live-accounts_ffb62c3` (real account service and gateway: 19 of 19), `2026-11-23_032814Z_security-scan_ffb62c3` (cargo audit, npm audit, token search: pass).

## 2026-11-22 - I6d checked in the Windows desktop app

### Changed
- Docs and roadmap: I6d is now checked in the Windows desktop app on the PC. The switch is off by default, the first start downloads the pinned Electron 43.8.3, `electron.exe` runs the server and extension host, and Code Spell Checker works ([run](../HistoryTest/runs/2026-11-22_200619Z_desktop-node-ext-electron_cc16e75/RUN.md)). No code changes.

## 2026-11-22 - Phase I6d: Electron compatibility host for Node extensions

### Added
- An optional **Electron compatibility host**, off by default. When it is on, the Node extension host runs our pinned server with Electron 43.8.3 (the one VS Code 1.145.2 ships) in Node mode, so extensions with native modules built for VS Code's Electron load. Electron is downloaded once from its GitHub release on the first start after the person agrees, and checked against a pinned SHA-256. The Node extensions panel has the switch and lists enabled extensions whose native modules are built for one runtime. New core module `core/src/electron_host.rs`, shell command `node_host_electron`. Page: [features/node-extensions-design.md](features/node-extensions-design.md#11-electron-compatibility-host-i6d).
- `app/tests/electron-host-e2e.sh` and the `abi-probe` test fixture ([commands/electron-host-e2e.md](commands/electron-host-e2e.md)). `core/examples/node_host_serve` takes `--electron-zip` and `--electron-sha256`.

### Fixed
- `THIRD-PARTY-NOTICES.txt` still listed url 2.5.8 and form_urlencoded 1.2.2 after the RUSTSEC-2026-0592 bump; regenerated.

Test evidence: HistoryTest `2026-11-22_121508Z_electron-pin_01bc30e` (pins match), `2026-11-22_121508Z_core_01bc30e` (core 116 passed), `2026-11-22_121522Z_ui_01bc30e` (UI smoke 118 of 118), `2026-11-22_121549Z_node-host-electron_01bc30e` (real server under Electron: the probe activates), `2026-11-22_121624Z_node-host-electron_01bc30e` (plain Node control: fails as expected), `2026-11-22_121653Z_security-scan_01bc30e` (fail: stale notices) and `2026-11-22_121745Z_security-scan_882c782` (pass).

## 2026-11-22 - Side track X3: missions in the VS Code extension

### Added
- A **Missions** view in the extension: link the open folder to a project on the gateway, send the folder, switch Autopilot and Auto Improve, start, pause, resume and stop missions, approve or deny their commands, triage Auto Improve proposals, and collect the work into the chat's **Changes to review** list (accepted per file). Same rules as the IDE's phase I4. Extension version 0.3.0. Page: [features/vscode-extension.md](features/vscode-extension.md).
- `core/tests/vectors/missions.json`: shared mission test cases (path grammar, ids, encoding, upload names, error messages, push and pull plans, view shapes, acceptance checks), run by `core/src/projects_vectors.rs` and the extension's `tests/missions.test.ts`.
- `vscode-extension/tests/ui/missions-smoke.cjs`: draws the Missions view in Chromium and checks what it posts.

### Changed
- The extension keeps its settings (gateways without keys, active gateway, models, Tools switch, links) in `state.json` in its global storage folder. Old values move over once.

### Fixed
- On VS Code 1.147 a saved setting (a removed gateway, a new link) sometimes came back or vanished a moment later, because `globalState` writes were undone. The settings file fixes it.

Test evidence: HistoryTest `2026-11-22_114442Z_core_ae1f4aa` (core with the shared mission cases: pass), `2026-11-22_115617Z_vscode-ext-unit_0c3ceb5` (35 of 35), `2026-11-22_115617Z_vscode-ext-integration_0c3ceb5` (real VS Code 1.147.0: pass), `2026-11-22_115715Z_vscode-ext-integration_0c3ceb5` (1.95.0: pass), `2026-11-22_114505Z_vscode-ext-ui_ae1f4aa` (Missions view: pass), `2026-11-22_115718Z_vscode-ext-audit_0c3ceb5` (npm audit: 0), `2026-11-22_115718Z_vscode-ext-package_0c3ceb5` (.vsix 0.3.0). The failed run `2026-11-22_114456Z_vscode-ext-integration_ae1f4aa` found the settings race.

## 2026-11-22 - Side track X2: agent tools with diff review in the VS Code extension

### Added
- The extension's chat has a **Tools** switch (on by default). With a trusted local folder open, the model can list, read and search the folder and propose edits and new files, with the same five tools, rules and limits as the IDE's phase I3. Each tool step shows in the chat. Proposals are listed under **Changes to review**: **Review** opens VS Code's read-only diff, and **Accept** (also in the diff's title bar) writes the file with a version check. **Reject** drops the change. New commands: **P2P-AI: Accept Change**, **P2P-AI: Reject Change**. Extension version 0.2.0. Page: [features/vscode-extension.md](features/vscode-extension.md).
- `core/tests/vectors/agent_tools.json`: shared agent-tool test cases (tool definitions and system prompt byte for byte, path rules, deny list, path normalising, edits with Windows line endings, line ranges, line counts, argument errors). The IDE runs them in `core/src/agent_vectors.rs` and the extension in `tests/agent.test.ts`.
- `vscode-extension/tests/ui/view-smoke.cjs`: draws the chat view in Chromium with a sample state and checks what it posts.

### Changed
- The extension declares limited support for Restricted Mode and virtual workspaces: chat works there, tools are off.

Test evidence: HistoryTest `2026-11-22_113321Z_core_67b1744` (core 104 + 7 passed), `2026-11-22_113334Z_vscode-ext-unit_67b1744` (extension 25 of 25), `2026-11-22_113346Z_vscode-ext-integration_67b1744` (real VS Code 1.147.0: pass), `2026-11-22_113352Z_vscode-ext-integration_67b1744` (real VS Code 1.95.0: pass), `2026-11-22_113429Z_vscode-ext-ui_739ab5c` (chat view: pass), `2026-11-22_113405Z_vscode-ext-audit_67b1744` (npm audit: 0), `2026-11-22_113405Z_vscode-ext-package_67b1744` (.vsix 0.2.0 built).

## 2026-11-22 - Side track X1: P2P-AI extension for VS Code and VSCodium

### Added
- `vscode-extension/`: a P2P-AI view with a streamed chat (Stop, New), plus the commands Add, Pick and Remove Gateway, Pick Model and Set Gateway Key. Keys are kept in VS Code's secret storage, and each gateway can have its own CA. It is built as `p2p-ai.vsix` with no run-time dependencies. Pages: [features/vscode-extension.md](features/vscode-extension.md), [commands/vscode-extension.md](commands/vscode-extension.md).
- `core/tests/vectors/gateway_client.json`: shared test cases that the IDE's Rust gateway client and the extension's TypeScript client both run, covering SSE lines, model lists, HTTP status, model ids, URLs, names and keys.

### Fixed
- The gateway URL check dropped text after an IPv6 `]` (for example `http://[::1]x`) instead of refusing it. The shared test cases found it.

Test evidence: HistoryTest `2026-11-22_112152Z_core_a704618` (core 99 + 5 passed, with the shared cases), `2026-11-22_112214Z_vscode-ext-unit_a704618` (extension 14 of 14), `2026-11-22_112214Z_vscode-ext-integration_a704618` (real VS Code 1.147.0: pass), `2026-11-22_112220Z_vscode-ext-integration_a704618` (real VS Code 1.95.0: pass), `2026-11-22_112222Z_vscode-ext-audit_a704618` (npm audit: 0), `2026-11-22_112223Z_vscode-ext-package_a704618` (.vsix built).

## 2026-11-22 - Phase I6c-4: our own Node extension host server

### Added
- Pheonix chose "Build our own server": `scripts/build_node_host.py` builds the Node extension host server from VS Code's MIT source at the editor library's exact version (1.145.2), with the Copilot extension and runtime and the marketplace debugger extensions left out. Linux x64 build: 93 MB. Page: [commands/build-node-host.md](commands/build-node-host.md).
- `core/examples/node_host_serve.rs`: installs a local server build through the core's own hash check, unpack, trust and start, for testing before it is published.
- UI smoke test option `NODE_HOST_REAL`: forwards the editor's connection to such a real server and checks in the server's own logs that it got the workspace and started extensions.

### Fixed
- Security: `url` 2.5.8 -> 2.5.9 in the desktop app (RUSTSEC-2026-0592, a crash on nested `blob:` URLs).
- Extensions could not save their state (`globalState`): the editor now registers the extension storage service (in memory; state lasts until the window reloads). Found with the real host: Git's first write failed.

### Changed
- Pins: the Node extension host is now our own build, published on the IDE repo's pre-release `node-host-1.145.2`. The repo was made public on 2026-11-22 so the app can download without signing in. Linux x64 is pinned (`SERVER_BUILD` 1.145.2, `VSCODE_VERSION` 1.145.2). The VSCodium 1.140 pins are removed, because the editor refused them anyway. The download size text now says about 90 MB.

- Windows x64 is pinned too (built on the PC, 86.6 MB). `scripts/build_node_host.py` now finds the Windows SDK's `signtool.exe`, which VS Code's Windows packaging step needs.

### Not done yet
- macOS and Linux arm64 have no builder, so they show Node extensions as not available. Checked on the PC: Code Spell Checker runs in the Windows desktop app with our server.

### Tests
- Linux x64 server build [run](../HistoryTest/runs/2026-11-22_053759Z_node-host-build_4096b2e/RUN.md); the real editor with that server, 116 of 116 [run](../HistoryTest/runs/2026-11-22_053720Z_ui-node-host-real_832a0a7/RUN.md) (an earlier run [is corrected by a note](../HistoryTest/runs/2026-11-22_053624Z_ui-node-host-real_4096b2e/NOTES.md)).

## 2026-11-22 - Phase I6c-3: Node host PC fixes and version check

### Fixed
- Node extensions were staged from the wrong folder, so the server listed none of them; the store's real layout is now copied.
- On Windows the Node host's `node.exe` (and container engine calls) opened a visible console window; they now start without one.
- Windows folder paths reached the editor as `\\?\D:\...`, which broke every file request of the Node host; the shell now sends the plain path.

### Changed
- Network folders (`\\server\share`) are refused for Node extensions with a clear message (`folder_not_local`).
- The shell reports the pinned server's VS Code version; the editor offers and connects the Node host only when it matches its own VS Code minor version, and the panel says why otherwise. Found on the PC: the editor library is VS Code 1.145.2 and the pinned VSCodium server 1.140, whose messages are numbered differently, so no extension could start. Node extensions therefore show as unavailable until a matching server is pinned (choice pending).
- The design page now says the editor library is built on VS Code 1.145.2 (it said 1.140); download size is about 85 MB.

### Tests
- PC click-through in the desktop app, partial (3 bugs fixed, version check verified, no Node extension ran) [run](../HistoryTest/runs/2026-11-22_042952Z_node-host_c727219/RUN.md); core unit tests 95 passed [run](../HistoryTest/runs/2026-11-22_042549Z_core_c727219/RUN.md); app unit tests 8 passed [run](../HistoryTest/runs/2026-11-22_042600Z_app-unit_c727219/RUN.md); UI smoke test 114 of 114 [run](../HistoryTest/runs/2026-11-22_042600Z_ui_c727219/RUN.md).

## 2026-11-22 - Phase I6c-3: the real Node extension host pinned

### Added
- Pins for VSCodium 1.140.06880's server on Linux x64/arm64, macOS x64/arm64 and Windows x64, with their SHA-256 (checked against the published hashes) and the server's commit. "Download and start Node extensions" now works on those systems.
- `core/tests/node_host_real.rs`: an ignored check that downloads, starts and probes the real server.

### Changed
- extensions.md no longer says Node extensions wait for I6c.

### Tests
- Real server on the PC, passed [run](../HistoryTest/runs/2026-11-22_015908Z_node-host_506f165/RUN.md); core unit tests 94 passed [run](../HistoryTest/runs/2026-11-22_015916Z_core_506f165/RUN.md).

## 2026-11-22 - Phase I6c-2: Node extensions in the editor

### Added
- Pheonix picked "VSCodium server, on first need" for Node extensions (design accepted).
- **Node extensions install** from Open VSX (same hash and signature checks) and run only in the local Node extension host of a trusted folder.
- Extensions view > **Node extensions** panel: trust the folder (its own click, with what Node extensions can do), download and start the host (names the size and the hash check), restart, stop, stop trusting. Starting or stopping reloads the window.
- The editor connects to the running host on 127.0.0.1 with its token and pinned commit, and the folder becomes the host's workspace, so Node extensions see real file paths.
- New npm package `@codingame/monaco-vscode-remote-agent-service-override` 39.0.5 (exact), loaded only when a host runs.

### Changed
- CSP `connect-src` adds `ws://127.0.0.1:*` and `http://127.0.0.1:*` for the page; the build removes local sources from the extension host iframe's CSP, so web extensions still can't reach this computer.
- Pins now carry the server's VS Code commit.

### Tests
- Core unit tests 94 passed [run](../HistoryTest/runs/2026-11-22_014615Z_core_10da8d4/RUN.md); UI smoke test 113 of 113 [run](../HistoryTest/runs/2026-11-22_014626Z_ui_10da8d4/RUN.md); app unit tests [run](../HistoryTest/runs/2026-11-22_014647Z_app-unit_10da8d4/RUN.md); static checks [run](../HistoryTest/runs/2026-11-22_014648Z_security-scan_10da8d4/RUN.md).

## 2026-11-21 - Phase I6c-1: Node extension host, core part

### Added
- Design page [features/node-extensions-design.md](features/node-extensions-design.md): Node extensions run in the MIT VSCodium server, downloaded on first need, as a local sidecar for trusted folders only (option A; Pheonix's pick is pending).
- Core module `node_host`: pinned server download with SHA-256 check (no pins yet, so nothing downloads until I6c-3 pins the real files), safe `.tar.gz` unpack, folder trust store, and a sidecar start on `127.0.0.1` with a random connection token in a 0600 file and an allow-listed environment.
- Shell commands `node_host_status`, `node_host_trust`, `node_host_start`, `node_host_stop`. The host stops when another folder opens, when trust is taken back, and when the app exits. The UI doesn't call them yet (I6c-2).
- New dependency: `tar` 0.4.46 (read-only use), with `filetime` 0.2.30.

### Tests
- Core unit tests 93 passed [run](../HistoryTest/runs/2026-11-21_232857Z_core_3e0d986/RUN.md); static checks failed once on stale licence notices [run](../HistoryTest/runs/2026-11-21_232914Z_security-scan_3e0d986/RUN.md), then passed [run](../HistoryTest/runs/2026-11-21_232948Z_security-scan_f363048/RUN.md).

## 2026-11-21 - Phase I6b: internet for web extensions, asked once per extension

### Added
- **Internet for web extensions** ([features/extensions.md](features/extensions.md#internet-for-web-extensions)), Pheonix's choice 2026-11-21: the first time a web extension tries to reach an https site, a card asks "Allow internet for X?" and names the site. Allowed extensions' `fetch` requests are made by the Rust core (public https only). The Extensions view shows which extensions have internet, with **Allow internet** and **Stop internet**.
- Core module `ext_net` (request checks and the request itself); shell commands `ext_set_network` and `ext_fetch`; extension entries gain `network` (off by default and after a reinstall).

### Changed
- The web worker extension host starts from `app/src/extHostWorker.ts`, which loads the request shim before VS Code's worker. The worker's CSP is unchanged (no network of its own).

### Tests
- Core unit tests 87 passed [run](../HistoryTest/runs/2026-11-21_231802Z_core_caf40d4/RUN.md); UI smoke test 105 of 105 [run](../HistoryTest/runs/2026-11-21_231813Z_ui_caf40d4/RUN.md); app unit tests [run](../HistoryTest/runs/2026-11-21_231829Z_app-unit_caf40d4/RUN.md); static checks [run](../HistoryTest/runs/2026-11-21_231829Z_security-scan_caf40d4/RUN.md).

## 2026-11-21 - Phase I6b: web extensions in a Web Worker

### Added
- **Web extensions** ([features/extensions.md](features/extensions.md#web-extensions-i6b)): extensions from Open VSX with a `browser` entry now install and run in VS Code's web worker extension host, a Web Worker in a hidden sandboxed iframe with no network, no Node, no Tauri commands and no page access. They work with the files open in the editor. The Extensions view labels them.
- Removing or turning off a web extension restarts the extension host without it, so its code stops at once.

### Changed
- The core installs extensions with a `browser` entry (also when they have a `main` entry too) as kind `web`; Node-only extensions are still refused (I6c). New refusal: web extensions asking for proposed VS Code APIs.
- CSP ([configuration/tauri-conf.md](configuration/tauri-conf.md)): `'unsafe-eval'` and the extension host iframe's script hash in `script-src`, `frame-src 'self'`, `frame-ancestors 'self'`. The IDE page gets its own stricter meta CSP without `'unsafe-eval'` (`app/vite.config.ts`).

### Tests
- Core unit tests 83 passed [run](../HistoryTest/runs/2026-11-21_215005Z_core_fd65ba7/RUN.md); UI smoke test 98 of 98 with 7 new web extension checks [run](../HistoryTest/runs/2026-11-21_215016Z_ui_fd65ba7/RUN.md); app unit tests [run](../HistoryTest/runs/2026-11-21_215028Z_app-unit_fd65ba7/RUN.md); static checks and scans [run](../HistoryTest/runs/2026-11-21_215028Z_security-scan_fd65ba7/RUN.md).
- Not run yet: the real desktop webviews on the PC and a live web extension install from open-vsx.org.

## 2026-11-21 - Phase I7: TandemForge on this computer as a model engine

### Added
- **TandemForge on this computer** ([features/tandemforge-engine.md](features/tandemforge-engine.md)): pair the IDE with a running TandemForge using the code it shows in Settings > Connected apps; chat and the agent then use TandemForge's local models (Ollama, LM Studio) through the same OpenAI-style API as a gateway. Nothing leaves the computer.
- Core module `tandemforge` (finds TandemForge's `engine.json`, loopback URL only, pairing code check) and gateway kind `tandemforge` (one entry; its port follows TandemForge at each use).
- Shell commands `tandemforge_status`, `tandemforge_connect`; Gateways view panel "TandemForge on this computer".
- Core test `tests/tandemforge_engine.rs` (ignored by default) that runs against a real TandemForge backend.

### Changed
- The HTTP client allows plain http only for loopback URLs the gateway check already allowed (dev gateway, TandemForge); everything else stays https only.

### Tests
- Core unit tests 83 passed [run](../HistoryTest/runs/2026-11-21_205545Z_core_1e284ce/RUN.md); UI smoke test 91 of 91 with 4 new checks [run](../HistoryTest/runs/2026-11-21_205557Z_ui_1e284ce/RUN.md); app unit tests [run](../HistoryTest/runs/2026-11-21_205604Z_app-unit_1e284ce/RUN.md).
- End to end against a real TandemForge backend with a fake Ollama [run](../HistoryTest/runs/2026-11-21_205630Z_tf-engine-e2e_1e284ce/RUN.md); static checks and scans [run](../HistoryTest/runs/2026-11-21_205639Z_security-scan_1e284ce/RUN.md).
- Not run yet: the two desktop apps side by side on the PC with a real model.

## 2026-11-21 - Phase I6a: Extensions from Open VSX, VS Code editor services

### Added
- **Extensions view** ([features/extensions.md](features/extensions.md)): search Open VSX, install with one click, turn extensions on or off, remove them, and pick a colour theme. Phase I6a installs extensions that only contribute files (colour and icon themes, grammars, snippets, language settings); extensions that run code are refused with the phase that adds their host (I6b web worker, I6c Node).
- Core `extensions` module: verified install (published SHA-256 **and** Open VSX Ed25519 signature, manifest must match the request), archive unpacked entry by entry with a path allow-list and size caps, store in the app data folder ([files/app-data.md](files/app-data.md)).
- Shell commands `ext_search`, `ext_install`, `ext_list`, `ext_set_enabled`, `ext_uninstall`, `ext_manifest`, `ext_file`.
- `app/stubs/jschardet`: a stand-in that keeps an unused LGPL-2.1+ dependency out of the installers ([files/jschardet-stub.md](files/jschardet-stub.md)).

### Changed
- The editor runs on `@codingame/monaco-vscode-api` 39.0.5 (VS Code's editor services): VS Code's TextMate grammars for about 30 languages and its Dark Modern theme. File language ids are VS Code's (`.tsx` is `typescriptreact`, shell scripts `shellscript`).
- CSP: `'wasm-unsafe-eval'` in `script-src`; `'self' data: blob:` in `connect-src`; `blob:` in `img-src` and `font-src` ([configuration/tauri-conf.md](configuration/tauri-conf.md)).
- `dompurify` is now an npm override (3.4.18) instead of the patched copy in `vite.config.ts`.
- New crates `zip` 9.8.1 (deflate only) and `flate2` 1.1.11 (pure Rust); THIRD-PARTY-NOTICES.txt regenerated (527 packages).

### Tests
- Core unit tests with 9 new extension tests [run](../HistoryTest/runs/2026-11-21_173347Z_core_848b60e/RUN.md); real install path on Open VSX files cached with curl (Dracula installed with a verified signature, two Node extensions refused) [run](../HistoryTest/runs/2026-11-21_173357Z_ovsx-cached_848b60e/RUN.md).
- UI smoke test 87 of 87 with 6 new Extensions checks, under the shipped CSP [run](../HistoryTest/runs/2026-11-21_173412Z_ui_848b60e/RUN.md); app unit tests [run](../HistoryTest/runs/2026-11-21_173418Z_app-unit_848b60e/RUN.md).
- tsc, rustfmt, clippy, `cargo audit` (no vulnerabilities), npm audit gate, licence gate [run](../HistoryTest/runs/2026-11-21_173522Z_security-scan_848b60e/RUN.md).
- Not run yet: a live install from open-vsx.org on the PC (the cloud container reaches the internet only through a proxy, which the IDE does not use).

## 2026-11-21 - Roadmap checklist in this repository

### Added
- [ROADMAP.md](ROADMAP.md): every phase of the IDE plan (I0 to I7, side track X, accounts) with its status and the pull request that shipped it. I0 to I5 are done; I6 extensions and I7 are next. Documentation only.

### Changed
- README.md and features/missions.md point to the checklist instead of an out-of-date "next" line.

## 2026-11-17 - README and user guide with screenshots

### Added
- [user-guide.md](user-guide.md): a screenshot tour of every view (editor, search, source control, gateways, agent chat, change review, missions, run and test, run approval), written for people new to the IDE.
- `docs/images/` (10 pictures) and `app/tests/docs-shots.mjs`, which retakes them from the built webview ([commands/docs-screenshots.md](commands/docs-screenshots.md)).

### Changed
- README.md rewritten for new users: what the IDE does, a feature table with screenshots, getting started, and an up-to-date status (it still said phase I1).

### Tests
- Screenshots: [run](../HistoryTest/runs/2026-11-17_225231Z_docs-shots_64acea3/RUN.md), 10 pictures, exit 0. UI smoke test still passes: [run](../HistoryTest/runs/2026-11-17_225240Z_ui_64acea3/RUN.md), 81 of 81.

## 2026-11-17 - npm audit gate with dated dev-only exceptions; picomatch ReDoS logged as an accepted risk

### Changed
- CI's supply-chain job and the local CI run `scripts/npm_audit_gate.py app` instead of `npm audit --audit-level=high`: shipped dependencies stay strict, and dev dependencies too, except advisories listed with an expiry in `app/npm-audit-exceptions.json` ([commands/npm-audit-gate.md](commands/npm-audit-gate.md)). The owner chose this option. Tests: [run](../HistoryTest/runs/2026-11-17_235209Z_security-scan_dc6d647/RUN.md).

### Security
- GHSA-fc5q-39xc-vjpf (picomatch ReDoS, CVE-2026-112366) has no fixed release; it reaches only build tooling (`vite`, `@tailwindcss/vite`), not the installers. Logged as an accepted risk in [SECURITY-LOG.md](SECURITY-LOG.md), to revisit when picomatch ships a fix. Run: [HistoryTest/runs/2026-11-17_232934Z_security-scan_64acea3](../HistoryTest/runs/2026-11-17_232934Z_security-scan_64acea3/RUN.md).

## 2026-11-17 - Third-party notices brought up to date

### Fixed
- `app/src-tauri/THIRD-PARTY-NOTICES.txt` regenerated: the I5c and I5d sandbox crates (12 more, 479 packages in all) were missing, so the release build's licence gate refused to build the installers on the PC. Every licence is on the allow-list. Run: [HistoryTest/runs/2026-11-17_193821Z_installers_377af6f](../HistoryTest/runs/2026-11-17_193821Z_installers_377af6f/RUN.md).

## 2026-11-17 - Phase I5d: Local container runner (Docker or Podman)

Requested by Pheonix on 2026-11-17: "include support for local container like docker or podman". Images follow the
recommended option (Red Hat UBI per framework; decision pending).

### Added
- **Local container, Docker or Podman** runner in Run and test and for the chat's runs: each run in a throw-away
  container on a copy of the folder, with no network, no capabilities, not as root, a read-only image and limits;
  Podman preferred, then Docker ([features/container-runner.md](features/container-runner.md)).
- Four images pinned by digest: UBI 9 Python 3.12, Node.js 22, Go toolset, and a Rust image built here from the
  pinned UBI 9 base. Tests pick the image from the framework; commands use the **Image** list.
- **Get image** in Run and test: the only way an image is downloaded or built; runs use `--pull=never`.
- Core module `container` (engine, images, prepare, run arguments, run); shell commands `container_images` and
  `container_prepare`; `run_start` and `agent_send` take the image.
- `core/examples/local_containers.rs` ([commands/local-containers.md](commands/local-containers.md)).
- Tests: core unit tests 68 -> 70, UI smoke 77 -> 81, real containers (Docker, Linux and Windows).

### Changed
- The snapshot, cache and output helpers of `localbox` are shared with the container runner; the container copy
  includes `node_modules` and `.venv` instead of linking them.

## 2026-11-17 - Phase I5c: Local sandbox on Windows (AppContainer)

Requested by Pheonix on 2026-11-17 ("include local os sandbox ported from tandemforge"). A Rust port of
TandemForge's `hostrun/winsandbox.py`, in toolchain mode.

### Added
- **Local sandbox on this computer** on Windows 10 (1703+) and 11: each run in an AppContainer with no capabilities
  (no network, loopback included) and a job object (kill on close, process, memory, CPU and UI limits); folders
  shared with the sandbox's own SID only for the run (recorded in `run-grants.json`, removed afterwards); `.exe`
  programs only, `npm` through `node.exe`; the container's own folder emptied after each run
  ([features/local-sandbox.md](features/local-sandbox.md)).
- Core module `localbox_win` (profile, grants, job object, process start, command-line quoting, environment block).
- Tests: `local_runs_are_confined_on_windows` (real Windows), quoting and environment-block tests; the
  `local_toolchains` example finds Windows programs as the sandbox does.

### Changed
- `windows-sys` 0.61.2 is a direct dependency of the core on Windows (already in the lockfiles).
- On Windows the snapshot copies `node_modules` and `.venv` instead of linking them.

## 2026-11-17 - Phase I5c: Local sandbox on this computer (Linux)

Requested by Pheonix on 2026-11-17: "include local os sandbox ported from tandemforge". A Rust port of TandemForge's
host runner (`hostrun/confine.py`) in toolchain mode (the recommended option; decision pending).

### Added
- **Local sandbox on this computer** runner in Run and test and for the chat's runs: a copy of the folder, run in
  new user, network, PID, mount, IPC, UTS and cgroup namespaces with Landlock, seccomp, rlimits and a wall-clock
  limit; no network, home folder hidden except toolchain folders (read only), changes thrown away
  ([features/local-sandbox.md](features/local-sandbox.md)).
- Core modules `localbox` (`available`, `run`) and `testparse` (framework commands and test counts, as the
  gateway's); `store::random_id`.
- Shell command `runners_list`; `run_start` and `agent_send` take the runner (`gateway` or `local-os`); the approval
  card says where the run happens.
- Per-folder build cache under `run-cache/` ([files/app-data.md](files/app-data.md)).
- `core/examples/local_toolchains.rs` ([commands/local-toolchains.md](commands/local-toolchains.md)).
- Tests: core unit tests 61 -> 68 (incl. the real-kernel `local_runs_are_confined`), UI smoke 75 -> 77, real toolchains 6/6.

### Changed
- `libc` 0.2.191 is a direct dependency of the core on Unix (already in the lockfiles).

## 2026-11-17 - Phase I5b: Run and test on the gateway sandbox

Requested by Pheonix (I5 order chosen 2026-11-17: gateway sandbox first, then a local OS sandbox ported from
TandemForge, then Docker/Podman).

### Added
- **Run and test** view: run the project's tests (cargo, go, make, npm, pytest, unittest) or one program (argument
  list, no shell) in the linked project's gateway sandbox; verdict, test counts, failing tests and output as text.
  Local sandbox and container are listed as coming next.
- Agent chat **Runs** switch (off by default): the assistant may ask for `run_tests` or `run_command`; each request
  shows an approval card and runs only after **Allow run**.
- Core module `runner` (`check`, `split_words`, `gateway_run`, `RunResult`); agent run tools behind a runner seam
  (`RunFn`), `tool_defs_for`, `system_prompt`; `Client::api_slow` (long calls).
- Shell commands `run_start` and `agent_decide`; `agent_send` takes `runs`.
- `core/examples/live_runs.rs` and `scripts/live_gateway_e2e.py --example`.
- Tests: core 64 -> 68 (incl. run tools through the runner only), UI smoke 64 -> 75, live gateway runs 13/13.
- Docs: `features/run-and-test.md`; `commands/live-gateway-e2e.md` updated.

### Changed
- The shared push flag (`sync_busy`) also covers runs, so a send, pull or run happen one at a time.

## 2026-11-17 - Installers and signed releases

Requested by Pheonix (thread "Ship signed installers and releases"). No Authenticode yet (Pheonix's choice); cosign-signed
`SHA256SUMS`.

### Added
- Installer settings in `tauri.conf.json` (publisher, licence page, per-user NSIS install, SHA-256 signing digest) and
  the licence texts as app resources: `LICENSE`, `NOTICE` and `app/src-tauri/THIRD-PARTY-NOTICES.txt`
  ([files/third-party-notices.md](files/third-party-notices.md)).
- Release procedure through the P2P-AI repository's `scripts/release_app.py --app ide` ([features/installers.md](features/installers.md)).

### Tests
- Cloud: licence gate, 467 packages all allowed ([run](../HistoryTest/runs/2026-11-17_085507Z_installers_1b95d91/RUN.md)); Linux .deb/.rpm
  build with the licence files installed ([run](../HistoryTest/runs/2026-11-17_085509Z_installers_1b95d91/RUN.md)). Windows installers:
  pending the PC run.

## 2026-11-17 - Workspace file access through a folder handle

Part of the security to-do sweep Pheonix asked for (2026-11-17).

### Security
- Every workspace read, listing, search, byte read for project sync and save now opens through a cap-std handle on the
  opened folder instead of checking a canonical path and then opening it. A folder swapped for a link between the two
  can no longer redirect the IDE outside the folder. Closes the `TODO(security)` in `core/src/workspace.rs`.

### Added
- Dependency `cap-std` 4.0.3 (core).

### Tests
- Core: 66 tests (2 new: folder swapped for a link after open is refused; workspace follows its renamed folder), fmt,
  clippy ([run](../HistoryTest/runs/2026-11-17_125223Z_core_6ebd731/RUN.md)). OSV: no advisories for the new crates ([run](../HistoryTest/runs/2026-11-17_125233Z_security-scan_6ebd731/RUN.md)).
  The Tauri shell could not build in the cloud container (no GTK libraries; marked invalid, [run](../HistoryTest/runs/2026-11-17_125226Z_shell_6ebd731/RUN.md)); CI builds it.

## 2026-11-17 - Phase I5a: Source Control view

Requested by Pheonix ("keep moving forward with the rest"; I5 order chosen 2026-11-17: gateway sandbox first, then a
local OS sandbox ported from TandemForge and Docker/Podman). Source control is the part of I5 that needs no runner.

### Added
- **Source control** view: branch with ahead/behind, Staged and Changes lists, view-only diff against the last
  commit, stage/unstage one file or all, commit with a message, the last 50 commits. Local only (no fetch, pull, push).
- Core module `scm` (the installed git, with repository programs and hooks off); `Workspace::check_rel`; shell
  commands `scm_status`, `scm_diff`, `scm_stage`, `scm_unstage`, `scm_commit`, `scm_log`.
- Tests: core 60 -> 64 (incl. a real-git round trip), UI smoke 57 -> 64.
- Docs: `features/source-control.md`.

### Fixed
- The real-git test now uses a file named `[a].txt` (a valid name on Windows that git would read as a pattern)
  instead of `*`, which Windows cannot create; the first Windows run failed there, not in product code.

### Changed
- `DiffReview` can be view-only (no Accept or Reject) with its own labels.

## 2026-11-17 - Phase I4: missions (Autopilot and Auto Improve)

Requested by Pheonix ("keep moving forward with the rest").

### Added
- **Missions** view: link the open folder to a gateway project (pick or create), **Send folder to the project**
  (changed files only, secrets kept local, report of skipped files), **Autopilot** and **Auto Improve** switches,
  start a mission with a goal, model and 1-8 acceptance checks, Pause, Resume, Stop (two clicks), approval review
  with the exact arguments, proposals (Accept, Dismiss, Snooze a week), and **Bring the work back** (Collect changes,
  Review changes into the existing diff review).
- Status bar **Autopilot** and **Auto Improve** chips show the project's switches and open Missions.
- Core modules `gwapi` (gateway API calls, multipart upload, capped download, error codes to fixed messages) and
  `projects` (push, pull, folder links, view shapes, acceptance checks); `agent::propose_external`;
  `Workspace::all_files` and `read_bytes`. 16 shell commands in `missions.rs`.
- `links.json` in the app data folder (folder-to-project links).
- Tests: core 49 -> 60 (incl. a fake-gateway integration test), UI smoke 45 -> 57.
- Docs: `features/missions.md`, `commands/live-gateway-e2e.md`.
- Live check `scripts/live_gateway_e2e.py` with `core/examples/live_missions.rs`: a real gateway, node and sandbox
  run an Autopilot mission end to end from the IDE core (19 of 19).
- Windows build and tests pass at bfae51f (`HistoryTest/runs/2026-11-17_085943Z_windows_bfae51f`).

### Changed
- `ChatView` refreshes **Changes to review** when work is brought back from a mission.

## 2026-11-17 - Phase I3: chat tools and diff review

Requested by Pheonix ("keep moving forward").

### Added
- Agent chat **Tools** switch (on by default with a folder open): the model can list, read and search the folder and
  propose edits and new files through the gateway's tools API; each tool step shows in the chat.
- **Changes to review** list and a side-by-side Monaco diff over the editor; **Accept and save** (version-checked) or
  **Reject** per file; an open tab reloads after an accept.
- Core module `agent` (tools, deny list for likely secrets, pending changes, turn loop with budgets); streamed
  `tool_calls` in the client; shell commands `agent_send`, `changes_list`, `change_get`, `change_accept`,
  `change_reject`. Core tests 41 -> 48, UI smoke 37 -> 45.
- Docs: `features/agent-tools.md`.

### Changed
- Saved chats may hold `tool` lines (never sent to a model).

### Fixed
- Switching from Agent chat to another view and back lost the chat in progress (the next answer started a new saved
  chat); the chat view now stays mounted.
- Windows: `edit_file` never matched a multi-line change in a file with CRLF line endings, because models send LF.
  The edit now adapts to the file's line endings and keeps them (found in the Windows click-through, core tests
  48 -> 49).

## 2026-11-17 - App icons: the P2P-AI logo with the IDE badge

Requested by Pheonix: one logo (the brain with network nodes) for every P2P-AI app, with something different per app.

### Changed
- `app/src-tauri/icons`: the logo with a purple `</>` badge replaces the placeholder; `bundle.icon` now lists the
  full Tauri set (`32x32.png`, `128x128.png`, `128x128@2x.png`, `icon.png`, `icon.icns`, `icon.ico`). Built by
  `branding/make_icons.py --ide-root` in the P2P-AI repository ([files/app-icons.md](files/app-icons.md)).

### Test evidence
- `HistoryTest/runs/2026-11-17_062058Z_branding_ea76006` (icons up to date and verified, imported from the P2P-AI run).
## 2026-11-17 - Phase I2b: public gateway list

Requested by Pheonix ("keep moving forward").

### Added
- Gateways view, **Public gateways**: a directory list (none by default), **Refresh list**, entries with region,
  latency, models, access mode and the prompt-logging statement, **Add** (saved as kind `public`).
- Core module `discovery`: the P2P-AI node's advert verifier ported (strict and canonical JSON, ed25519, id bound to
  key, endpoint and `client_access` rules), signed latency probe, `directories.json`, a public-only resolver.
- Shell commands `directories_list`, `directories_set`, `public_list`, `gateway_add_public`.
- Tests: the shared protocol vectors (copied to `core/tests/vectors/`) and a fake directory; core tests 31 -> 41, UI
  smoke test 30 -> 37 checks.
- Docs: `features/public-gateways.md`, `files/discovery-vectors.md`; `files/app-data.md` gains `directories.json`
  and kind `public`.

### Changed
- Gateways of kind `public` are only ever reached at public addresses (also for chat and Check).
- **Unpin** is offered for any pinned gateway that is not the local one.

### Security
- New dependencies ed25519-dalek 2.2.0, base64 0.22.1, getrandom 0.2.17 (already in the tree); cargo audit: no
  advisories for them.

## 2026-11-17 - Phase I2a: gateways and chat

Requested by Pheonix ("keep moving forward" after phase I1).

### Added
- Gateways view: add the gateway on this computer (from its setup folder: port and CA) or one by address; key in the
  OS keychain; active gateway; Check (latency, models); pin a CA; replace key; remove with two clicks.
- Agent chat: model picker, streamed answers over a Tauri channel, Stop, answers shown as text with code blocks.
- Chat history per open folder on this computer: list, reopen, search, delete with two clicks.
- Status bar gateway chip (opens the Gateways view; INSECURE — DEV ONLY badge for a plain-http loopback gateway).
- Core modules `gateways`, `client`, `chats`, `store`; 21 new core tests (fake gateway over loopback); UI smoke test
  grew from 17 to 30 checks.
- Docs: `features/gateways-and-chat.md`, `files/app-data.md`.

### Security
- New dependencies ureq 3.5.2 (rustls), serde_json, keyring 4.2.0; accepted RustSec "unmaintained" notices for
  zbus 5's `zvariant`, `zvariant_derive`, `zbus_names` on Linux (SECURITY-LOG).

## 2026-11-17 - Phase I1: editor shell

Requested by Pheonix (IDE plan, ADR-029 in the P2P-AI repository; mockup approved 2026-11-17).

### Added
- Rust core `p2p-ide-core`: workspace folder with confined paths, folder listing, text reads, atomic saves with a
  SHA-256 version check, plain-text search, with caps on every size.
- Tauri shell with six typed commands and the native folder picker (called from Rust only).
- React webview in a VS Code-style layout: activity bar, explorer, search, Monaco editor tabs with unsaved markers,
  Ctrl+S, conflict banner, status bar; Chat, Missions, Gateways and Extensions shown as coming in later phases.
- CI: core and shell lint and tests, webview build and UI smoke test, npm audit and cargo audit.
- Windows check: built, tested and clicked through on a Windows 11 PC (HistoryTest runs
  `2026-11-17_051458Z_windows_ba63e5c`, `_054000Z_windows_ba63e5c`, `_054500Z_windows_e30cb3e`).
- `HistoryTest/` and the recorder `scripts/history_test.py` (copied from the P2P-AI repository), `CLAUDE.md`, docs.

### Fixed
- Blank window in release builds: `freezePrototype` is off because Monaco cannot load with a frozen
  `Object.prototype`; the UI smoke test now applies the freeze when the config asks for it.
- Status bar showed the previous tab's language after switching tabs until the cursor moved.

### Security
- Monaco's vendored DOMPurify 3.4.15 is replaced by the patched 3.4.18 at build time (SECURITY-LOG).
- `style-src 'unsafe-inline'` in the CSP for Monaco (accepted risk, SECURITY-LOG).

### Test evidence
- `HistoryTest/runs/2026-11-17_045740Z_core_fe528ba`, `..._045741Z_shell_fe528ba`, `..._045746Z_webview_fe528ba`,
  `..._045806Z_ui-smoke_fe528ba` (16/16), `..._045808Z_security-scan_fe528ba` (npm audit 0),
  `..._045933Z_security-scan_fe528ba` (cargo audit: 0 vulnerabilities, 2 upstream warnings).
