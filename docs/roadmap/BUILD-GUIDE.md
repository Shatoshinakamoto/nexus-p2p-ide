# NEXUS P2P IDE: how to build the open roadmap goals

Written 2027-01-02 for Google Antigravity (which builds) and Claude (which audits). It contains no checkboxes on purpose.

- **Every open table row:** [BUILD-GUIDE-ROWS.md](BUILD-GUIDE-ROWS.md). Checkbox rows are in [../ROADMAP.md](../ROADMAP.md).
- **Shared folder rules:** `docs/WORKING-GUIDE.md` at the top of the monolithic repository (`projects/nexus-p2p-ide`).
- **Private repository:** GitHub jobs do not start until billing is fixed, so the local run is the proof.

## 0. Rules before any work

1. Read the row's status first. Several rows are built and wait only for a computer check or the owner's yes.
2. A row is built only when a person can use it in the app, and a test goes through that way.
3. Never take the foreground window; pickers before text boxes; no switch that exists only on the command line.
4. Anything that starts a program or opens the network is off until the person turns it on, and stays on loopback unless
   the row says otherwise.

## 1. How completion is checked

Acceptance text met, a test that fails without the change, the run archived in `HistoryTest/`, and the status cell naming the
screen, test and commit. Claude's audit confirms or reopens it.

```bash
cd app && npm ci --ignore-scripts && npm run check && npm test && npm run build && npm run ui-smoke
cd core && cargo test && cargo clippy --all-targets -- -D warnings      # and the same in app/src-tauri
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/universal_roadmap_inventory.py --check
cargo audit                                                              # on each Tauri update
```

## 2. Work packages, in order

### A. Live checks of things already built (`I8g`, `M7`, `M8`, `M9/M10`, `M12`)

These need the owner's PC or a Mac. Nothing is left to write unless a check fails.

1. `M7` Dev-Orchestrator: run the page against a real gateway; check the sidecar hash pin, loopback only, and that closing
   the app ends the child processes.
2. `M9/M10` routing pages: save a setup, dry run it, confirm the gateway uses it. The decider model's licence is the
   owner's decision.
3. `M8/M12`: macOS sandbox on a Mac; the Codex helper with the real pinned binary.
4. `I8g`: install an extension from Open VSX, check the webview, run the extension in VSCodium, click through Accounts.

Record each as an archived run with screenshots, then update the row.

![Existing screenshot with demo data: missions](../images/missions.png)
![Existing screenshot with demo data: gateways](../images/gateways.png)
![Existing screenshot with demo data: approving a run](../images/run-approval.png)
![Existing screenshot with demo data: reviewing a change](../images/review-change.png)

### B. Sheprd concepts (`SHP`)

**Do not build the IDE halves of these yet.** A Claude thread built the engine halves of `SHP-1` to `11` and `13` to `25`
(waiting for a merge) and is doing `SHP-12` and the IDE reading of `refs/nexus/checkpoints` next. What is free is in
[nexus-engine build-guide/SHP.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/claude/project-thread-db7n8l/docs/roadmap/build-guide/SHP.md) (mostly fleet screens: `SHP-N6`, `N7`, `N11`, `N12`, `N14`, `N15`). An IDE
screen for one of them follows the steps there. The master plan copy is edited in `nexus-engine` and copied here.

### C. LTX and FocusQueue/Kairos concepts (`LTX`, `FQK`)

The IDE copies of these plans are the same rows as the engine's. **Full steps for each open row are in `nexus-engine`:**
[LTX.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/claude/project-thread-db7n8l/docs/roadmap/build-guide/LTX.md) (includes the IDE rows `LTX-I1` to `I7`) and [FQK.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/claude/project-thread-db7n8l/docs/roadmap/build-guide/FQK.md). Build in the IDE only what a row
or those steps name for the IDE. Never open, search or copy the Kairos-IDE code (AGPL). `LTX-PC-*` rows are computer
checks. Desktop screen mock-ups are in the engine's [BUILD-GUIDE.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/claude/project-thread-db7n8l/docs/roadmap/build-guide/../BUILD-GUIDE.md), section M. The links point at
the branch of engine pull request 640; after it merges, read the same paths on `main`.

### D. Screens and easy use (`UIX-31`)

Built in draft pull request 68 by the "Redesign NEXUS apps" work, which was still open on 2027-01-02. Do not build it
again, and check whether it merged before you change missions, the
agent workspace, the orchestrator or repository memory. For new screens match the pictures above, use lists and steppers
instead of typing, and make new pictures with `app/tests/docs-shots.mjs`.

### E. Security

`AUD-IDE-02a`: six GTK3 warnings wait for a Tauri release. Re-run `cargo audit` on each update; do not silence them.

### F. Added on `main` on 2027-01-02, after the row list was made

| Item | What is left | Check |
|---|---|---|
| `LTX-I1` | the Source control action is built ([page](../features/log-mend.md)). Only the same action inside agent-worktree merges is open, whatever the older row list and the linked steps say | after a worktree merge with log conflicts, the button keeps both sides' entries; a test goes through that path |
| `VID-3`, `VID-10` (IDE parts) | steps in [VIDEO-REFERENCE-FOLLOW-UPS.md](VIDEO-REFERENCE-FOLLOW-UPS.md). `core/src/workflow_kv_hints.rs` had no caller | as the row says |
| `nexus.kv2_span_anchor.v1` (Wave N11) | only tests call it. Wire it into the place that quotes a file span to the model, or ask the owner to remove it | a test goes through the screen or command that uses it |
| Approval lifetime and one-use ledger (Wave N11) | pull request 113 connects it and was being audited on 2027-01-02. **Do not build it** unless that pull request is closed without merging | the audit of pull request 113 |

## 3. Not to build without the owner

Rows marked "Not planned now", publishing and releases, signing, and any licence change.
