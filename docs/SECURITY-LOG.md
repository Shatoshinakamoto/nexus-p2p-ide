# Security log

Every security patch, hardening change, CVE remediation and accepted risk, newest first.

## 2027-01-02 — Used-nonce list bounded by bytes as well as by count
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-400, CWE-294
- **Affected:** `core/src/wait_dag_live.rs` (`decide_approval`)
- **What changed:** 256 KiB limit for the list; expired entries are dropped when it is full; live entries stay and a
  new approval is refused.
- **Why it is secure now:** the list cannot grow past what can be saved, and no live nonce is forgotten.
- **Verification:** `a_long_nonce_list_still_saves_and_never_forgets_a_live_nonce` failed before
  (`PayloadTooLarge`) and passes now.

## 2027-01-02 — Enforce 900 s approval lifetime and single-use nonce ledger in `wait_dag_live::decide_approval` (`NXH-ENT-03`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-294 (authentication/approval replay), CWE-613 (insufficient expiration), CWE-400 (unbounded state), CWE-639 (scope isolation)
- **Affected:** `core/src/wait_dag_live.rs` (wired into Tauri command `wait_dag_decide_approval` in `app/src-tauri/src/wait_dag.rs` with no signature change)
- **What changed:** `StoredApprovalCard` now records optional `issued_at_epoch_s` (`#[serde(default)]`) on attach; `WaitDagSessionStore` now holds a bounded (`MAX_CONSUMED_NONCES = 4_096`), scope-isolated `(owner_scope, nonce) -> expires_at_epoch_s` ledger persisted compactly in `sessions.json` (`#[serde(default)]`); `decide_approval` fails closed on lifetimes `> 900 s` (including `901 s`, `1095 d`, and legacy cards missing `issued_at_epoch_s`), preserves expired-card refusal on approve, and refuses any re-attached card whose nonce was already decided (`approve` or `reject`), including across sessions, delete/re-import, and save/load restarts. Expired ledger entries are pruned only when the ledger reaches `4_096` entries; if all `4_096` remain unexpired, new approvals fail closed with `ApprovalNonceCacheFull` while replays still return `ApprovalReplayed`.
- **Why it is secure now:** the real `decide_approval` path enforces both the `900 s` ceiling and single-use nonces without relying on callers or tests, keeps nonce namespaces isolated per `owner_scope` (no cross-tenant oracle), rejects duplicate persisted ledger entries and nonces over `128` bytes, and returns fixed non-leaking error strings (CWE-209).
- **Still open:** no UI or Tauri command attaches an approval card yet, and the `nexus.kv2_span_anchor.v1` check in `wave_n10_dual_lane_compression_eval.rs` remains unconnected; `NXH-ENT-03` and `NXH-W12-02` stay open until wired end-to-end. Pre-existing `gitleaks` warnings remain in older archived runs under `HistoryTest/` (outside this change).
- **Verification:** `cargo test --manifest-path core/Cargo.toml` (`757 passed; 0 failed; 7 ignored`, including `decide_approval_enforces_900s_max_lifetime_and_legacy_missing_issued_at`, `decide_approval_refuses_reattached_same_card_nonce_and_persists_ledger`, `decide_approval_nonce_ledger_is_bounded_and_prunes_expired_when_full`), `cargo clippy --all-targets -- -D warnings`, `cargo fmt -- --check`, `cargo check --manifest-path app/src-tauri/Cargo.toml`, and [2027-01-02_153039Z_core_e6e2e60](../HistoryTest/runs/2027-01-02_153039Z_core_e6e2e60/RUN.md) (per-file `gitleaks` exit `0`).

## 2027-01-02 — Wave N11 checks that are not connected yet (PR 111, recorded afterwards)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-294 (replay), CWE-613 (lifetime)
- **Affected:** `core/src/wave_n10_dual_lane_compression_eval.rs`, `app/src/waveN10DualLaneEval.ts`
- **What changed:** the approval lifetime window and nonce ledger, and the KV2 anchor check, were added as functions.
- **Why it is not protection yet:** nothing outside their tests calls them. `wait_dag_live::decide_approval` clears a
  decided card and refuses an expired approval, but sets no 900 s upper limit. No screen or command attaches an
  approval card today. Connecting the checks is open.
- **Verification:** search for callers; `HistoryTest/runs/2027-01-02_142716Z_webview_7bd317b` and `HistoryTest/runs/2027-01-02_142449Z_core_b23c4a6`.

## 2027-01-02 — A new action that rewrites files after a merge (LTX-I1)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-367, CWE-400, CWE-829
- **Affected:** `core/src/log_mend.rs`, `core/src/scm.rs`, `app/src-tauri/src/scm.rs`
- **What changed:** new `scm_mend_logs` command for three fixed log files.
- **Why it is secure now:** no repository script is run; fixed names; fails closed; see
  [features/log-mend.md](features/log-mend.md).
- **Verification:** core tests, `HistoryTest/runs/2027-01-02_122457Z_core_638fe00`.

## 2026-12-30 — Bump `zbus` to `5.19.2` and `zvariant` to `5.15.2` (`RUSTSEC-2026-0740`, `RUSTSEC-2026-0741`, `HX-18`)
- **Type:** CVE remediation
- **CVE / CWE / advisory:** `RUSTSEC-2026-0740` (D-Bus message disconnect / memory exhaustion), `RUSTSEC-2026-0741` (untrusted data memory exhaustion / panic)
- **Affected:** `app/src-tauri/Cargo.lock` (`zbus` `5.19.1 -> 5.19.2`, `zvariant` `5.15.1 -> 5.15.2`, `zvariant_utils` `4.2.0 -> 4.2.1`).
- **What changed:** Minimal lockfile patch bumps via `cargo update -p zbus --precise 5.19.2` and `cargo update -p zvariant --precise 5.15.2` with zero manifest changes or new ignores.
- **Why it is secure now:** Removes both vulnerabilities reported by live `cargo audit` (NIST SI-2, RA-5, SSDF RV.1.1).
- **Verification:** `cargo audit` reported 0 vulnerabilities (only pre-existing accepted warnings remain under `AUD-IDE-02a`).

## 2026-12-29 — Bump `zbus` to `5.19.1` (`RUSTSEC-2026-0724`, `HX-18`)
- **Type:** CVE remediation
- **CVE / CWE / advisory:** `RUSTSEC-2026-0724` (D-Bus unknown header field disconnect)
- **Severity:** Medium — `5.5` (RustSec advisory score; live `cargo audit` run 2026-12-29)
- **Affected:** `app/src-tauri/Cargo.lock` (`zbus` `5.19.0 -> 5.19.1`, `zbus_macros` `5.19.0 -> 5.19.2`).
- **What changed:** Minimal lockfile patch bump via `cargo update -p zbus --precise 5.19.1` with zero manifest changes or new ignores.
- **Why it is secure now:** Removes the reported `RUSTSEC-2026-0724` vulnerability from `cargo audit` (NIST SI-2, RA-5, SSDF RV.1.1).
- **Verification:** `cargo audit` exited `0` (0 vulnerabilities; pre-existing accepted warnings remain tracked under `AUD-IDE-02a`).

## 2026-12-26 — Training records on community items (DST-11)
- **Type:** hardening (with a new feature that shows claims from outside)
- **CVE / CWE / advisory:** none. CWE-345, CWE-347, CWE-20, CWE-400, CWE-451, CWE-918, CWE-79
- **Severity:** not scored; new code, no known attack
- **Affected:** `core/src/{training_lineage,community,community_scores}.rs`, `app/src-tauri/src/community.rs`, `app/src/components/{CommunityLineage,CommunityPanel}.tsx`, `app/src/lib/communityLineage.ts`. No package was added
- **What changed:** the item view reads signed training records about the item's file from the active gateway
- **Why it is secure now:** a record counts only when its content id, its signature for its own kind and the file it names fit; the gateway's list is a hint; request paths hold fixed words and checked content ids (NIST SI-10, AU-10)
- **Accepted risk:** the ML-DSA-65 half of a hybrid signature is not checked here, as for manifests; a record proves who said something, not that it is true, and the page shows the key
- **Verification:** [2026-12-26_222216Z_core_48b0660](../HistoryTest/runs/2026-12-26_222216Z_core_48b0660/RUN.md) (719 core tests, clippy of core and shell), [2026-12-26_222426Z_app_48b0660](../HistoryTest/runs/2026-12-26_222426Z_app_48b0660/RUN.md) (49 window tests, 362 browser checks); 0 failed

## 2026-12-26 — Scores on community items (CSH-33)
- **Type:** hardening (with a new feature that shows numbers from outside)
- **CVE / CWE / advisory:** none. CWE-345 (whose number it is), CWE-20, CWE-451, CWE-636, CWE-770, CWE-918, CWE-79
- **Severity:** not scored; new code, no known attack
- **Affected:** `core/src/{community_scores,community,bench_scores}.rs`, `app/src-tauri/src/community.rs`, `app/src/components/{CommunityScores,CommunityPanel}.tsx`, `app/src/lib/communityScores.ts`. No package was added
- **What changed:** the item view reads benchmark scores from the local scores file, or replay scores and vote counts from the active gateway
- **Why it is secure now:** benchmark scores are found by content id, so a package cannot borrow a score by its name; answers of a gateway are checked for shape and range, and a wrong one gives no score; request paths hold a checked content id only (NIST SI-10)
- **Accepted risk:** votes and replay scores are the gateway's own count, which the page says; single votes are not verified in the IDE
- **Verification:** [2026-12-26_174647Z_core_6ca8f6e](../HistoryTest/runs/2026-12-26_174647Z_core_6ca8f6e/RUN.md) (core, 685 tests); [2026-12-26_174805Z_app_6ca8f6e](../HistoryTest/runs/2026-12-26_174805Z_app_6ca8f6e/RUN.md) (shell, 35 window tests, 333 browser checks, scripts); [2026-12-26_174637Z_community_6ca8f6e](../HistoryTest/runs/2026-12-26_174637Z_community_6ca8f6e/RUN.md) (real `nexus-share` and a real hub: list, vote, read the count).

## 2026-12-26 — An imported card no longer counts as finished work
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-345, NIST SP 800-53 SA-11, AU-10
- **Severity:** no CVSS score made; the person had to import the file, and nothing ran or was approved by it
- **Affected:** `core/src/develop_exchange.rs`, `core/src/ade.rs`
- **What changed:** a spec card that a file calls built comes to Review as an open card; the preview shows its whole text and linked
  files; a deletion in a file leaves archived cards alone.
- **Why it is secure now:** "built" is only given on this computer, by the person, with every task, check and file in order.
- **Verification:** `cargo test --lib -- ade develop_exchange`; runs `HistoryTest/runs/2026-12-26_201442Z_ide-app_68246a4` (whole workflow; the core job
  stopped at a lint) and `HistoryTest/runs/2026-12-26_202336Z_ide-app_85597e0` (core, shell lint and extension after the repair: pass).

## 2026-12-26 — Second list of faults: extension, missions, commits, packages and copies
- **Type:** patch
- **CVE / CWE / advisory:** no CVE. CWE-59 and CWE-200 (hidden files through a hard link or a dependency folder), CWE-636 and CWE-451 (files taken for deleted), CWE-862 and CWE-15 (files that steer later runs), CWE-367 and CWE-345 (another commit than the one shown), CWE-732 (permissions after a save), CWE-400 (waiting for a pipe), CWE-20 (a name that stands twice in a settings file)
- **Severity:** not scored. Found by our own review on 2026-12-26; no report of use. Three points matter most: the VS Code extension could read a hidden file through a hard link and send its text to the chosen gateway; very large folders could lose files in the gateway project; a key file could get into a community package if the later search for keys missed it
- **Affected:** `core/src/{workspace,projects,gwapi,runner,localbox,community_publish,mission_snapshot,agent_turn,precommit_secret_scan,settings_io,secret_redactor,command_risk}.rs`, `app/src-tauri/src/{agent,agent_commits,missions,ade,main}.rs`, `app/src/`, `vscode-extension/src/{agent,missions,gateway}/`, `vscode-extension/src/missionsView.ts`. One dependency changed: `minimatch` 11.0.9 to 11.0.13 in the packer of the VS Code extension (GHSA-3924-r96c-gp9w, low, not part of the extension that people install)
- **What changed:** see the [changelog](CHANGELOG.md) of the same day, one line per fault
- **Why it is secure now:** the extension judges the file that is really open, like the app. "Gone" is asked from the disk, and any doubt keeps the file. The person's yes for steering files is sent only after the gateway asked for it, and the gateway checks the owner itself. A commit of the agent carries the SHA-256 of what was on the screen (OWASP LLM06, NIST AC-6)
- **Accepted risk:** a hard link inside a dependency folder to a secret outside the open folder is not recognised. Deeper in a dependency folder, files with names such as `*.pem` can be read by a run in the local sandbox, because packages need them. On a Mac, quitting with Cmd+Q was not tried and may close without the question about unsaved text
- **Verification:** a test for each fault that a test can show. Run: [2026-12-26_151351Z_ide-app_5cf025a](../HistoryTest/runs/2026-12-26_151351Z_ide-app_5cf025a/RUN.md): 640 tests of the core, 7 of the shell, 32 of the webview, 327 checks in the window, 71 of the extension, 0 failed; [2026-12-26_151814Z_vscode-extension_5cf025a](../HistoryTest/runs/2026-12-26_151814Z_vscode-extension_5cf025a/RUN.md) after the change of the packer

## 2026-12-26 — Sheets, page previews and file checkers read untrusted files
- **Type:** hardening (controls of a new feature)
- **CVE / CWE / advisory:** none; CWE-79, CWE-94, CWE-116, CWE-22, CWE-200, CWE-400, CWE-362, CWE-345
- **Severity:** not scored; no fault in earlier versions
- **Affected:** `core/nexus-sheet/` (copy of nexus-engine's reader), `core/src/{sheets,checkers,ade,ade_spec,agent}.rs`,
  `app/src-tauri/src/{sheets,ade}.rs`, `app/src/nxs/`, `app/src/components/{FileSide,ProblemList,SpecCard}.tsx`
- **What changed:** the window shows calculated sheets and pages made from project files, and board cards depend on what a checker says
- **Why it is secure now:** formulas are data, never code. The grid refuses text that would be a formula. The page preview makes no HTML
  and follows no link. Sheets are read only below the page's folder, without private names. The core checks the saved file itself before a
  card is done (NIST SA-11); only the person takes a file off a card, archives a spec card or imports. The copied reader is
  pinned by SHA-256 (NIST SI-7, SR-4)
- **Dependencies:** num-bigint 0.4.8, num-rational 0.4.2, num-traits 0.2.19, num-integer 0.1.47 are new. `cargo audit` 0.23.0 on 2026-12-26: no
  vulnerability in either lock file; the shell keeps the six warnings about other packages (chrono, glib, proc-macro-error, zbus_names, zvariant, zvariant_derive) that it had before
- **Verification:** `HistoryTest/runs/2026-12-26_151429Z_ide-app_5e1be66`

## 2026-12-26 — Secrets are refused where text is saved, masked where it leaves, and files from another program change nothing by themselves (FQK-6, 8, 13, 41, 42)
- **Type:** hardening (with new features that read files from outside)
- **CVE / CWE / advisory:** none. CWE-312, CWE-532, CWE-200, CWE-201 (secrets and personal data in stored and sent text); CWE-22, CWE-59, CWE-367, CWE-345, CWE-400, CWE-770, CWE-20 (hand-off folders); CWE-362 (two windows, one board); CWE-407 (scan time); CWE-88, CWE-306 (command line, second start)
- **Severity:** not scored; no attack is known. The parts that read files from outside are new, and the Agent workspace is off until the person turns it on
- **Affected:** `core/src/{secret_redactor,ade,develop_exchange,handoff,instance,a2a,repo_memory,checkpoints}.rs`, `app/src-tauri/src/{ade,exchange,instance,a2a,main}.rs`, `app/src/components/{HandoffPanel,AgentWorkspaceView}.tsx`. No package was added; `serde_json` got its own feature `float_roundtrip`, and the lock files did not change
- **What changed:** one detector (`secret_redactor`) now decides at every place where the board, notes, checkpoint labels and tasks for outside agents are written, and cleans every export. It knows more key formats and runs in linear time. Hand-off folders are read through one folder handle against a fixed list of names, sizes and SHA-256 sums; every record is checked before the board changes, and a secret in one is masked before it is read or shown. A placeholder or code beside a password's name is recognised by its whole form, not by how it begins. The board is changed under a file lock. The command line knows two constants and nothing else
- **Why it is secure now:** a write that holds a known secret shape fails closed with a message that does not repeat it (NIST SI-10, SC-28). What comes from a file is never the person's work, never approved and never done, and an existing record changes or goes only when the person picks it (NIST AC-3, AC-6, OWASP LLM01). The person sees the exact files before they are written
- **Accepted risk:** the scan finds known shapes only; a secret in a new form passes it, which is why the preview comes first. The manifest of a hand-off is not signed: it shows damage, not tampering. The one-window rule is a convenience and protects nothing. Text saved before this change stays as it is until it is saved again. Nothing here was tested on Windows or macOS yet
- **Verification:** 352 made-up secrets of 22 families through every write and export: 0 left in clear; 11 passwords as people make them up: refused or masked at every place; of 500 sentences put together from 20 beginnings and 25 endings 0 were refused, and of about 138,000 lines in `docs/` 3 (the rules were improved with those lines); one refused folder per rule; 500 two-sided edits: 0 silent changes; 20 second starts and 20 kills of the real program. Runs: [2026-12-26_150617Z_core_5a3fa31](../HistoryTest/runs/2026-12-26_150617Z_core_5a3fa31/RUN.md), [2026-12-26_145924Z_shell_1bdfcfe](../HistoryTest/runs/2026-12-26_145924Z_shell_1bdfcfe/RUN.md), [2026-12-26_150120Z_shell_1bdfcfe](../HistoryTest/runs/2026-12-26_150120Z_shell_1bdfcfe/RUN.md), [2026-12-26_150125Z_ui_1bdfcfe](../HistoryTest/runs/2026-12-26_150125Z_ui_1bdfcfe/RUN.md), [2026-12-26_150839Z_security-scan_5a3fa31](../HistoryTest/runs/2026-12-26_150839Z_security-scan_5a3fa31/RUN.md)

## 2026-12-26 — Release workflow, test recorder and minimatch
- **Type:** hardening; CVE remediation (development tool)
- **CVE / CWE / advisory:** GHSA-3924-r96c-gp9w (minimatch 11.0.6 to 11.0.9); CWE-829 and CWE-250 (release workflow), CWE-532, CWE-636 and CWE-1333 (recorder)
- **Severity:** not scored by us. minimatch is used only by the packager of the VS Code companion, on our own files. No report of use
- **Affected:** `.github/workflows/{release,regenerate-roadmap-once}.yml`, `scripts/history_test.py`, `vscode-extension/package-lock.json`
- **What changed:** every job of the release workflow could write to the repository and used actions by a movable tag; now one job may write and every action has a commit id. The recorder blanks key-like values, bounds two rules that were slow on long lines, and refuses a run that gitleaks would flag. minimatch is 11.0.13, two weeks old on this day; the newest version was a few hours old and was left out on purpose
- **Why it is secure now:** least privilege (NIST SP 800-53 AC-6), fixed inputs (SR-3, SLSA), a record that cannot be changed later is checked before it exists (AU-9), and a scanner that gives no answer counts as a finding
- **Accepted risk:** without gitleaks on the machine only the built-in rules check a run, and the recorder says so
- **Verification:** 30 recorder tests, 64 tests of the companion, `npm audit` 0 and osv-scanner without findings, release steps tried with a stand-in for the upload: [2026-12-26_144152Z_release-tools_01a0366](../HistoryTest/runs/2026-12-26_144152Z_release-tools_01a0366/RUN.md)

## 2026-12-26 — Protections that existed only as code now work in the window
- **Type:** hardening, with patches
- **CVE / CWE / advisory:** no CVE. CWE-798 and CWE-312 (keys in commits), CWE-778 and NIST AU-9, AU-10 (records), CWE-451 (risk mark, address in the preview, files that would be removed), CWE-400 (Stop), CWE-20 (settings file), CWE-276 (claims table), CWE-532 (rest of a key block in masked text)
- **Severity:** not scored. Found by our own review on 2026-12-22; no report of use. The largest loss was possible with "Send folder to the project": files that a mission had made only in the project were removed without a question
- **Affected:** `core/src/{records,dev_orch,precommit_secret_scan,edit_hunks,mission_snapshot,agent,agent_turn,ade,client,container,projects,runner,settings_io,secret_redactor,agent_locks,gateways}.rs`, `app/src-tauri/src/{records,lease,main,agent,run,scm,agent_commits,missions,net,ade}.rs`, `app/src/`. No dependency was added or changed
- **What changed:** see the [changelog](CHANGELOG.md) of the same day
- **Why it is secure now:** a commit with a known form of a key stops until the person saw the place and says yes. Records hold fixed words, times, exit codes and masked commands, in files of the owner only; a chain that does not check gets no new lines. Only a person can remove a check, so a model cannot finish an item by removing the check that fails (NIST SA-11). The enrolment token and node key of the board are random and lie in files that only the owner can read; the admin key is new at each start and only in memory
- **Accepted risk:** the receipts are signed with a key on the same computer, and nothing notices a deleted activity file. A gateway on this computer without a key trusts every program on this computer; that is the choice of whoever runs it. The risk mark and the key check know patterns, not meaning. After Stop, the connection to a silent gateway may stay open until its time limit; nothing it sends is used. The app still does not check its own files at the start, because there is no signed release
- **Verification:** a test for each point. Run: 630 core tests, 32 webview tests and 320 window checks passed; 8 core tests are ignored (they need a real gateway, node or tool). The test with the real Go gateway was run by hand on Linux. [2026-12-26_132042Z_ide-app_644e31b](../HistoryTest/runs/2026-12-26_132042Z_ide-app_644e31b/RUN.md)

## 2026-12-26 — Twelve safety faults in the core and the window
- **Type:** patch
- **CVE / CWE / advisory:** no CVE. CWE-59 and CWE-706 (another name for a file), CWE-200, CWE-732 and CWE-281 (permissions after a save), CWE-834 and CWE-400 (waiting for a pipe), CWE-312 and CWE-532 (passwords in saved chats), CWE-451 (the card did not show everything), CWE-269 and CWE-285 (a permission given without a question), CWE-295 (a CA from a file, not shown)
- **Severity:** not scored. Found by our own review on 2026-12-22; no report of use. The first one matters most: a link inside the folder with an ordinary name let the assistant read a hidden file such as `.env` and send its text to the chosen gateway
- **Affected:** `core/src/{real_path,guarded}.rs` (new), `core/src/{workspace,agent,projects,folder_explain,secret_redactor,runner,localbox,container,codexbox,mission_snapshot,settings_io,uacl_opt_in}.rs`, `app/src-tauri/src/{main,agent,uacl_jarvis}.rs`, `app/src/` (chat, editor, run view, settings import, unsaved dialog). No dependency was added or changed
- **What changed:** see the [changelog](CHANGELOG.md) of the same day, one line per fault
- **Why it is secure now:** the rule is checked on the handle of the opened file, not only on its name, so the name cannot be changed between check and use (CWE-367, NIST AC-3, AC-6). The person sees all of what they allow (OWASP LLM06). Rights are raised only in a dialog that the page cannot draw or answer (NIST AC-6). Every new check refuses when it cannot decide
- **Accepted risk:** chats saved before this day can hold passwords that the older rules missed; they are not rewritten without the person's word. On Windows a saved file takes the permissions of its folder. `tls_pin_sha256` of a public gateway entry is read and not compared ([public-gateways](features/public-gateways.md)). The Windows part of the file check has a test that must still run on a PC; the macOS part has not been compiled on a Mac
- **Verification:** a test for each fault; 617 core tests, 31 webview tests and 303 window checks passed, npm and cargo audit without vulnerabilities. Run: [2026-12-26_125045Z_ide-app_3291fb7](../HistoryTest/runs/2026-12-26_125045Z_ide-app_3291fb7/RUN.md)

## 2026-12-22 — A minimum benchmark score is enforced before anything is sent (NBS-51)
- **Type:** hardening (new feature with a security decision in it)
- **CVE / CWE / advisory:** none. CWE-636 (not failing securely), CWE-602 (check on the wrong side), CWE-367 (check and use), CWE-345 (claims taken for measurements), CWE-20, CWE-400 and CWE-770 (files from outside), CWE-59, CWE-79, CWE-117, CWE-209, CWE-532
- **Severity:** not scored; new code, nothing was exploitable before
- **Affected:** `core/src/bench_scores.rs` (new), `core/src/client.rs`, `app/src-tauri/src/{bench,net,agent,missions}.rs`, `app/src/components/{ModelScores,BenchScoresPanel,ChatView,MissionsView}.tsx`. No dependency was added, so no CVE lookup was needed
- **What changed:** the person can set the least score a model needs before it gets a chat message, a turn with tools or a mission. The check is in the Rust core, on the connection that sends. A minimum on one benchmark is handed to a gateway only after it proved that it knows the field, because an older server would ignore the field and answer with any model
- **Why it is secure now:** everything that can't be decided is a refusal: a missing, damaged or swapped file, an unknown model, a result for another kind of computer, a server that can't check, damaged settings (NIST SC-24, SI-10). The question to the gateway holds one dot and nothing of the conversation. Names from the files are shown as text; paths, prompts and gateway text stay out of messages and logs
- **Accepted risk:** the two files are not signed (the records behind them are, and `nexus-bench` checks them), so whoever can write them decides which models pass. A mission is checked when it starts, not when it is resumed. Tasks sent to another agent and the VS Code extension follow no minimum yet ([limits](features/benchmark-scores.md#6-limitations--known-risks))
- **Verification:** 595 core tests, 290 window checks, ten checks taken out one at a time (each noticed), and the real chain of gateway, node and model. Runs: [2026-12-22_181426Z_core_f0afe60](../HistoryTest/runs/2026-12-22_181426Z_core_f0afe60/RUN.md), [2026-12-22_181427Z_shell_f0afe60](../HistoryTest/runs/2026-12-22_181427Z_shell_f0afe60/RUN.md), [2026-12-22_181445Z_ui_f0afe60](../HistoryTest/runs/2026-12-22_181445Z_ui_f0afe60/RUN.md), [2026-12-22_181446Z_core_f0afe60](../HistoryTest/runs/2026-12-22_181446Z_core_f0afe60/RUN.md), [2026-12-22_181447Z_core_f0afe60](../HistoryTest/runs/2026-12-22_181447Z_core_f0afe60/RUN.md), [2026-12-22_181849Z_security-scan_f440241](../HistoryTest/runs/2026-12-22_181849Z_security-scan_f440241/RUN.md)

## 2026-12-22 — Public site: tighter response headers, a list of public documents, and pages that may only name what exists
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-693 (a policy wider than needed), CWE-1021 (framing), CWE-200 and CWE-532 (exposure through published documents), CWE-79 (document text in HTML), CWE-1104 and NIST SP 800-53 SA-5, SA-11 (statements about controls must match the system)
- **Severity:** not scored. No exploit was found: the old policy allowed connections to addresses on the reader's own computer and framing below `/examples/apps/`, and no page used either
- **Affected:** `site/vercel.json`, `site/tools/` (new builder and checks), `site/content/` (new), all pages under `site/`, `README.md`. No code of the IDE changed
- **What changed:** `connect-src 'self'` and `frame-src 'none'`; the two rules for example apps are gone. `check.mjs` fails when a rule for a sub-folder is looser than the main one. Repository documents reach the site only through an allow-list, pass a scrubber for keys, private addresses, personal paths and e-mail addresses, and lose links to repositories that are not public. The finished pages are checked again. Guides name their gaps in a box that the check requires
- **Dependencies:** `highlight.js` 11.12.0, `katex` 0.19.1, `markdown-it` 15.0.3, `markdown-it-container` 4.0.0 and `mermaid` 12.4.0 are new, only for the build, pinned with integrity hashes and installed without install scripts. `npm audit` on 2026-12-22: 0 known vulnerabilities ([configuration/site-tools-package.md](configuration/site-tools-package.md))
- **Why it is secure now:** a page can load and reach files of its own site only (OWASP ASVS V14.4), and an internal document cannot become public because a new file appeared in another folder (NIST AC-22)
- **Accepted risk:** the scrubber and the wording rules are pattern lists; a secret in a new form would pass them. gitleaks runs on the folder before each commit
- **Verification:** `HistoryTest/runs/2026-12-22_175141Z_site_1ba38af`; `gitleaks dir site`: no leaks

## 2026-12-22 — Public site: security claims without code are gone, and the check that keeps them out is strict
- **Type:** hardening (documentation accuracy)
- **CVE / CWE / advisory:** none; CWE-1104, NIST SP 800-53 SA-5 and SA-11 (statements about controls must match the system)
- **Severity:** not scored. No code of the IDE changed. The old panels described controls that do not exist, for example a pinned node key, a vault that hands keys to test runs, signed run receipts and an offline mode for the whole app
- **Affected:** `site/tools/flows/` (26 new files), `site/tools/flows-legacy.json` (deleted), `site/tools/check.mjs` (`FLOWS_STRICT = true`), `site/visuals/index.html`. No dependency was added, so no CVE lookup was needed
- **What changed:** the last 59 unchecked panels were rewritten from the source or removed. Where a control has limits (which secrets are not masked in saved chats, what a changed file list does not notice, what web extensions can still reach) the panel says so
- **Why it is secure now:** a reader can rely on the page when deciding what the IDE protects. A visual without a cited source file and name fails the site check (SSDF PW.7)
- **Accepted risk:** the check proves that a cited name is in a cited file, not that the sentence about it is right. Two readings of the code cover that today; a later code change can make a sentence wrong without failing the check
- **Verification:** [`HistoryTest/runs/2026-12-22_145626Z_site_bc397e9`](../HistoryTest/runs/2026-12-22_145626Z_site_bc397e9/RUN.md): 36 tests passed, 56 visuals checked, 0 problems. All 224 steps were opened by hand-started script in headless Chromium at 1440 px and at iPhone 13 size: no console error, no text outside a box (not in the run folder)

## 2026-12-22 — The name of a private repository no longer reaches the public site
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200 (exposure of internal information), CWE-1333 (the pattern has no nested repeats), CWE-532 (the check does not print the name); NIST AC-22 (publicly accessible content)
- **Severity:** not scored. No secret, code or data of the private repository was on the site; reference pages made from public documents showed its name and some paths inside it.
- **Affected:** `site/tools/ecosystem.mjs`, `site/tools/build.mjs`, the built pages and data files under `site/`
- **What changed:** `hidePrivate()` replaces the name, and a path written with it, by the words `master-service` in every file the builder writes. The site check has a fourth rule that fails when a published `.html` or `.json` file still holds the name.
- **Why it is secure now:** the rule sits in the one place where files are written, and a page written another way is caught by the check before it is published.
- **Residual risk:** the public repositories' own documents still mention the name; that text was already public and is not changed here. A new spelling has to be added to the pattern.
- **Verification:** `node --test site/tools/ecosystem.test.mjs` 8 passed; `node site/tools/check.mjs` and `node site/tools/check-ecosystem.mjs --site ide` no problems. Run: `HistoryTest/runs/2026-12-22_141051Z_site_362212e`

## 2026-12-22 — Unsent chat text was carried into another folder's chat (PC check SHP-PC-5)
- **Type:** hardening
- **CVE / CWE / advisory:** none (first-party). CWE-449 (the interface does something other than what the person asked for); CWE-770 for the cap on the text that is kept.
- **Severity:** no CVSS; low. Text typed for one folder's chat stayed in the message box when another folder was opened, including the worktree of a new fork, so one press of Enter would have sent it in a chat it was not written for. Nothing was sent by the app itself, and nothing left the computer without that key press. Found on the owner's PC at 8e9cdf3, before any release.
- **Affected:** `app/src/components/ChatView.tsx` (webview only; no core or shell change), `app/tests/ui-smoke.mjs`. No dependency was added or changed, so no CVE lookup was needed.
- **What changed:** on every real change of folder the message box is emptied. The unsent text is kept in the view's memory (at most 100,000 characters, the newest part beyond that), shown only as a character count in a bar above the message box, and put back as text when the person presses **Put it in the message box**, or dropped with **Discard**. Text already kept is not lost when the folder changes again.
- **Why it is secure now:** a prompt reaches a model only from the chat the person typed it in or moved it to themselves. The kept text is never sent, never written to disk and never rendered as markup (it goes back as a textarea value; CWE-79 does not arise). The same pass also stopped the window from scrolling and made scroll bars dark; those two are display fixes with no security effect and are recorded in the changelog only.
- **Accepted risk:** the kept text lives until it is put back, discarded or the app is closed; it is not tied to the folder it was typed in, so the person decides where it goes.
- **Verification:** ui-smoke checks "SHP-9 unsent text is not carried into the fork's chat", "the kept text comes back only when asked" and "kept text can be discarded"; with the fix taken out the first of them fails (the text is in the fork's box). Run folder: [`HistoryTest/runs/2026-12-22_133044Z_ide-app_8f42aef`](../HistoryTest/runs/2026-12-22_133044Z_ide-app_8f42aef/RUN.md) (core 572 passed, 0 failed, 6 ignored; webview unit 23; ui-smoke 272 passed, 0 failed). The Windows window itself: PC recheck pending (SHP-PC-6).

## 2026-12-22 — Public site: a visual may only describe code that exists; flow text is validated and escaped
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-1104 and NIST SA-11 (a public page described security code that is not in the repository), CWE-79 (flow text reaches HTML), CWE-22 and CWE-59 (the checker opens files named by a flow), CWE-20 (shape of a flow file), CWE-400 (size limits).
- **Severity:** not scored. No exploit: the fault was wrong public statements about security controls, not a flaw in the IDE.
- **Affected:** `site/tools/{flows.mjs,check-flows.mjs,flows.test.mjs,flows-legacy.json,build.mjs,check.mjs}` and `site/tools/flows/` (new), `site/assets/{ide-visuals.js,ide-extra.css}`, `site/visuals/index.html`. No new third-party dependency, so no CVE lookup was needed.
- **What changed:** the 60 panels of the Visuals page were text inside the page script. 32 file names they showed are not in this repository and their badges claimed results nothing measured. A panel is now a flow file; each step cites a source file and names in it. The build stops on a malformed flow file, and the site check fails when a cited file or name is missing. Panels not yet rewritten are labelled "Not checked against the code".
- **Why it is secure now:** flow files are validated against an allow-list of keys, types, lengths and fixed vocabularies before use (NIST SI-10, CWE-20); every value is escaped on output and the page script writes text only, so the strict Content-Security-Policy still holds (CWE-79, ASVS V5.3); a cited path must be a plain relative path whose real location is inside the repository (CWE-22, CWE-59); size limits bound the work (CWE-400); wording that claims a measurement, a certification or a guarantee is refused.
- **Accepted risk:** the checker proves that a cited name is in a cited file, not that the sentence about it is right; review covers that. 59 older panels remain on the page with a visible warning until they are rewritten or removed.
- **Verification:** `node --test site/tools/flows.test.mjs` (13 pass, 0 fail), `node site/tools/check-flows.mjs` (1 checked, 59 older, 0 problems), `node site/tools/check.mjs` (no problems). The page was opened in headless Chromium at 1440 px and at iPhone 13 size, and with JavaScript off: 60 panels, no console error, no text outside a box, page not wider than the screen. HistoryTest run: `HistoryTest/runs/2026-12-22_133045Z_site_92d0f97`.

## 2026-12-22 — Public site: deployments only for site changes (branch `site-live`), new workflow with a write token
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-400 (deployment allowance used up by unrelated pushes), CWE-829 and CWE-78 (what may run with a write token), CWE-20 and CWE-22 (shape of the two inputs), CWE-345 (no rewrite of the published branch).
- **Severity:** not scored. Availability only: on 2026-12-22 Vercel refused new deployments of the site ("Deployment rate limited"), so a fix could not have been published. Nothing was exposed.
- **Affected:** `site/vercel.json`, `.github/workflows/site-live.yml` (new), `site/tools/site-live.test.mjs` (new), `docs/configuration/site-vercel.md`, `docs/configuration/site-live-workflow.md` (new). No new third-party dependency and no action is used, so no CVE lookup was needed; the `gh` command comes with GitHub's runner image.
- **What changed:** Vercel no longer deploys `main`. A workflow moves the branch `site-live` forward to a commit of `main` only when that push changed a file under `site/`, and Vercel deploys that branch. `ignoreCommand` is removed.
- **Why it is secure now:** a deployment is created only for a site change, so other work cannot use up the allowance (NIST SC-5). The workflow grants nothing at the top level and `contents: write` to one job (NIST AC-6); it has no checkout and no third-party action, so no repository or outside code runs with the token (SLSA, NIST SP 800-161); its two inputs come from GitHub, are passed through `env` and are pattern-checked; the branch update is refused unless it is a fast-forward (NIST CM-3).
- **Correction:** the entry of the same day ("fewer deployments") listed as an accepted risk that it was not documented whether a skipped deployment counts toward the limit. It is documented by Vercel and it counts. That is why the first rule was not enough.
- **Accepted risk:** the workflow token can write repository contents for the length of one short job. The Vercel project's Production Branch is a dashboard setting outside the repository; until it is `site-live`, new deployments are previews.
- **Verification:** `node --test site/tools/site-live.test.mjs` (8 pass, 0 fail), `node site/tools/check.mjs` (no problems), `node site/tools/check-ecosystem.mjs --site ide` (0 problems). The workflow itself first runs when this change reaches `main`. Run folder: `HistoryTest/runs/2026-12-22_120925Z_site_9a20216`.

## 2026-12-22 — Public site: one validated list of sister sites, a public allow-list for repository links, fewer deployments
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-200 (links to non-public repositories), CWE-601 and CWE-918 (hosts on a fixed allow-list; the live check follows no redirect), CWE-183 (allow-list instead of deny-list), CWE-20 (strict manifest validation), CWE-79 (values escaped on output), CWE-400 (deployment allowance, request caps).
- **Severity:** not scored. No known exploit.
- **Affected:** `site/tools/{ecosystem.mjs,ecosystem.json,check-ecosystem.mjs,check.mjs,build.mjs}`, `site/vercel.json`, `site/assets/site.css`, the generated pages. No new third-party dependencies, so no CVE lookup was needed.
- **What changed:** every link between the NEXUS sites is written from `site/tools/ecosystem.json`, which is validated before use (https only, host on a fixed list, repository on a public allow-list, relative paths without `..`, unknown keys refused, 64 KB cap). `check.mjs` now fails on a link to a page a sister site does not promise and on a link to any repository of the project account that is not on the allow-list. `vercel.json` deploys only `main` and `site-preview/...` branches and skips deployments that change nothing under `site/`.
- **Why it is secure now:** repository links are denied by default (NIST AC-3); the manifest is the single checked input for cross-site links (NIST SI-10); unfinished work branches no longer get a public preview copy and cannot use up the deployment allowance that a security fix would need (NIST SC-5). No control was removed: the Content-Security-Policy and the other headers are unchanged.
- **Accepted risk:** the three shared files are copies in four repositories and can drift; the command page gives the checksum comparison. Whether a deployment skipped by `ignoreCommand` counts toward Vercel's daily limit is not documented; the branch rule does not depend on it.
- **Verification:** `node site/tools/build.mjs` (8 pages), `node site/tools/check.mjs` (no problems), `node site/tools/check-ecosystem.mjs --site ide` (0 problems); the visuals page opened in headless Chromium at 1366 and 390 pixels wide (60 of 60 visuals draw and answer every stage button).
## 2026-12-22 — Conflict markers can no longer reach main unnoticed; log merges are mended, not hand-edited (plan LTX-X1)
- **Type:** hardening (repository tooling)
- **CVE / CWE / advisory:** none. CWE-78 / CWE-88 (commands built from file names), CWE-22 / CWE-59 (paths and links from the index), CWE-367 (file swapped during the write), CWE-400 (oversized input), CWE-150 (control characters in output).
- **Severity:** no CVSS (no vulnerability in shipped code). KEV: no. On 2026-12-21 conflict markers were committed and pushed in this repository's `docs/CHANGELOG.md` (fixed in 97971ac).
- **Affected:** new `scripts/mend_conflicts.py`, `scripts/test_mend_conflicts.py`, `docs/commands/mend-conflicts.md`; `.github/workflows/ci.yml` (job `supply-chain`). Development tooling only: not built into the app or any package.
- **What changed:** a tool merges the append-only logs entry by entry from Git's own base, ours and theirs versions and rebuilds the HistoryTest index; CI fails when any tracked text file holds conflict markers.
- **Why it is secure now:** the tool touches only the fixed log names and the HistoryTest index; Git is called with argument lists, never through a shell; paths from the index are checked to stay inside the repository and symlinks are refused; files are size-capped and written through a new temporary file in the same folder; it refuses (and changes nothing) when both sides changed the same entry or anything else is unclear, so an entry is never dropped or invented (NIST SP 800-53 CM-3, SI-10). The CI check is a second, independent gate.
- **Verification:** [2026-12-22_113959Z_tools-mender_dbbf92f](../HistoryTest/runs/2026-12-22_113959Z_tools-mender_dbbf92f/RUN.md): the new CI step run here (25 of 25 tests pass, `--check` finds 0 markers in 2,732 tracked files; the script is byte-identical to nexus-engine's). The real two-sided merge of large logs was measured in nexus-engine (its run `2026-12-22_113601Z_tools-mender_b080736`: 4 conflicted files mended in 1.14 s). First real use, the merge that brought this change onto main: [2026-12-22_114128Z_tools-mender_00bab48](../HistoryTest/runs/2026-12-22_114128Z_tools-mender_00bab48/RUN.md), 4 conflicted files mended in 0.56 s, both sides' entries kept.

## 2026-12-22 — Finishing a worktree with an open file deleted part of it and left it stuck (PC check SHP-PC-3)
- **Type:** patch
- **CVE / CWE / advisory:** none (first-party). CWE-459 (incomplete cleanup), CWE-754 (an expected failure was not handled before the destructive step); integrity and availability of the person's files (NIST SI-7, CP-10).
- **Severity:** no CVSS. On Windows, finishing a worktree while another program held a file open made git delete the `.git` link, its registration and some files, then stop; the app then showed the folder as damaged and refused to report on or remove it. The branch and its commits survived. Found on the owner's PC at 0ee6c16, before any release.
- **Affected:** `core/src/agent_worktrees.rs` (`remove`, `report`, `folder`, new `movable`, `left_files`, state `leftover`, error `Busy`), `app/src/components/WorktreesSection.tsx`. Also `core/src/checkpoints.rs` (`add -u` pathspec, `\\?\` index path) and `core/src/agent_locks.rs` (15 s lock wait).
- **What changed:** before git removes anything the folder is renamed to `<id>.leaving` and back; a failure returns "a file is open" with nothing changed. A real folder (not a link) at exactly the recorded place with no `.git` entry is treated as the rest of an interrupted removal: the report lists every file still in it (links listed, never followed; 200,000 entry cap), and only with that report's token is the rest deleted with `remove_dir_all`, followed by `git worktree prune`. A folder with a `.git` entry that is not this repository's worktree stays untouched as before. Worktree git calls pin `core.longpaths=true`.
- **Why it is secure now:** the destructive step is not started when it cannot finish, and the stuck state has a confirmed way out. The deletion path stays inside `<canonical app data folder>/agent-worktrees/<repository key>/<checked id>` (CWE-22), never follows links (CWE-59), and needs the token of the list the person saw (CWE-367). Accepted change: a folder someone swapped in at that place without a `.git` entry can now be removed too, but only after its full file list is shown and confirmed.
- **Verification:** new tests `what_an_interrupted_removal_left_can_be_finished`, `a_folder_that_cannot_be_moved_is_not_half_removed`, `a_worktree_with_a_very_long_path_is_made_reported_and_removed`; changed `only_worktrees_the_app_recorded_are_touched`. Run folder: [`HistoryTest/runs/2026-12-22_113124Z_ide-app_9f08eb7`](../HistoryTest/runs/2026-12-22_113124Z_ide-app_9f08eb7/RUN.md) (core 572 passed, 0 failed, 6 ignored; webview unit 23; ui-smoke 266 passed, 0 failed). The open-file case itself can only be made on Windows: PC recheck pending.

## 2026-12-22 — Repository memory: notes reach the chat model as labelled data; the model may only propose (plan SHP-5)
- **Type:** hardening (new feature with its own controls) and accepted risk
- **CVE / CWE / advisory:** none (first-party). CWE-22 / CWE-73 (note names allow-listed), CWE-59 / CWE-367 (no links followed; `O_NOFOLLOW` and a second check on the open handle on Unix), CWE-639 (no read without a repository scope), CWE-312 / CWE-532 (secret patterns refused on save and masked when sent), CWE-362 / CWE-377 (OS file lock, version check, unique temporary names), CWE-400 / CWE-770 (caps on notes, sizes, query, hits, proposals and both prompt budgets), CWE-209 / CWE-117 (fixed messages and audit words). OWASP LLM01, LLM06; NIST AC-3, AC-4, AU-3.
- **Severity:** no CVSS (new feature, no known vulnerability). KEV: no.
- **Affected:** `core/src/repo_memory.rs` (new), `core/src/review_notes.rs` (`fence_for` shared inside the crate), `app/src-tauri/src/{memory,agent,main}.rs`, `app/src/components/{RepoMemoryPanel,AgentWorkspaceView}.tsx`, `app/src/ipc.ts`.
- **What changed:** see `docs/features/repository-memory.md`. Notes are stored outside the working tree, per repository; the assistant gets them only after the person turns that on for the repository, in front of the person's message, inside fences the note text cannot close, within two separate budgets; `propose_note` only adds to a review list and can never name `MEMORY.md`.
- **Why it is secure now:** every name, text, scope and file is checked as untrusted; nothing a model writes is saved without the person's Accept; notes never enter the system prompt. **Accepted risks:** a model still reads note text, so prompt injection is reduced, not removed; the secret screen knows shapes only; on Windows the link check before opening a note is not atomic. Formal compliance needs an assessment.
- **Verification:** 15 unit tests, 2 git integration tests, 2 fake-gateway turn tests, 12 ui-smoke checks (hostile names, links, tool arguments, fence breaking, concurrent writers). ci.yml replay: core 555 passed, 0 failed, 6 ignored; webview unit 23 passed; ui-smoke 248 passed, 0 failed; shell fmt/clippy clean. Run folder: [`HistoryTest/runs/2026-12-22_095936Z_ide-app_d59a3d8`](../HistoryTest/runs/2026-12-22_095936Z_ide-app_d59a3d8/RUN.md). No dependency or lockfile changed, so the supply-chain job was not run.

## 2026-12-22 — Rewind and fork: a chat action that can restore files and seed a new chat (plan SHP-9)
- **Type:** hardening (new feature with its own controls)
- **CVE / CWE / advisory:** none (first-party). CWE-693 / NIST CP-10 (files go back only with a ticked box and typed words, checked in the core, and only through the existing restore with its safety checkpoint), CWE-362 / CWE-367 (refused while a turn runs; chat cut under an OS file lock; one git write at a time), CWE-20 / CWE-129 / CWE-73 (chat loaded by id, position must name a prompt or an answer, checkpoint links allow-listed), CWE-400 / CWE-770 (32 KiB excerpt cap, checked before use), CWE-116 / OWASP LLM01 (speaker lines in an excerpt cannot be forged by message text), OWASP LLM06 (a fork replays no tool call and sends nothing), CWE-312 / CWE-532 (excerpt passes the secret redactor; audit lines are fixed words), CWE-79 (all texts rendered as text).
- **Severity:** no CVSS (new feature, no known vulnerability). KEV: no.
- **Affected:** new `core/src/rewind_fork.rs`, `app/src-tauri/src/rewind.rs`, `app/src/components/RewindFork.tsx`; changed `core/src/{chats,checkpoints,agent_turn,lib}.rs`, `app/src-tauri/src/{agent,checkpoints,main}.rs`, `app/src/{App.tsx,ipc.ts}`, `app/src/components/ChatView.tsx`, `app/tests/ui-smoke.mjs`.
- **What changed:** see `docs/features/rewind-and-fork.md`. Found and fixed while building: the turn link is cleared before anything can refuse a turn, so a turn that never starts is not linked to the checkpoint of the turn before (a rewind would have offered the wrong state).
- **Why it is secure now:** the rewind adds no new way to write files; it calls the reviewed restore and nothing else, and a refused restore leaves the conversation as it was. A fork carries only text the person saw. Accepted risks: the excerpt is still untrusted text for the next model (the person reviews it; the header says no tool was run again); a restore covers the whole folder, the person's later edits included (kept in the safety checkpoint); the redactor is best effort; a plain chat save from a second window does not take the chat lock. Formal compliance needs an assessment.
- **Verification:** 13 unit tests in `core/src/rewind_fork.rs` and 1 in `core/src/agent_turn.rs` (hostile ids, positions, links, oversized excerpt, running turn, other-branch checkpoint, untouched ignored and secret files); 14 ui-smoke checks. ci.yml replay on the tree as pushed (rebased onto repository memory, SHP-5): core 569 passed, 0 failed, 6 ignored; webview unit 23 passed; ui-smoke 262 passed, 0 failed; shell fmt/clippy clean. No dependency changed, so the supply-chain job was not run. Linux only (Windows: PC check SHP-PC-5). Run folder: [`HistoryTest/runs/2026-12-22_100426Z_ide-app_c3bb91d`](../HistoryTest/runs/2026-12-22_100426Z_ide-app_c3bb91d/RUN.md). Before the rebase: [`HistoryTest/runs/2026-12-22_100056Z_ide-app_8fac7e8`](../HistoryTest/runs/2026-12-22_100056Z_ide-app_8fac7e8/RUN.md) (core 550, ui-smoke 250, 0 failed).

## 2026-12-22 — Lock table shared by two windows could be damaged; checkpoint restore changed line endings (PC checks SHP-PC-2, SHP-PC-1)
- **Type:** patch
- **CVE / CWE / advisory:** none (first-party). CWE-362 / CWE-367 (two processes interleaved load-change-save of the lock table), CWE-377 (both wrote the same `<table>.json.tmp`), CWE-459 (a damaged table stayed until deleted by hand); integrity of restored files (NIST CP-10, SI-7).
- **Severity:** no CVSS. Availability and integrity of an advisory feature: on Windows the lock table became unreadable within a few rounds with two windows, and a restore rewrote LF files as CRLF; a long-path file was missing from checkpoints without a message. No confidentiality impact. Found on the owner's PC at nexus-p2p-ide 43af463, before any release.
- **Affected:** `core/src/agent_locks.rs` (`save`, new `guard`, `load_or_reset`, `TurnLocks`), `app/src-tauri/src/locks.rs`, `core/src/checkpoints.rs` (every git call).
- **What changed:** unique temporary file per save, created with `create_new` and synced before the rename; an operating-system file lock on `<table>.json.lock` around every load-change-save in every window (released by the OS if the process dies; three-second bounded wait, CWE-833); an unreadable regular table file is moved to `.bad` and replaced by an empty table (audit `agent-lock table_reset`), while non-regular or oversized paths are still refused. Checkpoint git calls pin `core.autocrlf=false`, `core.safecrlf=false`, `core.longpaths=true`.
- **Why it is secure now:** writers are serialised across processes and can no longer share a temporary file; nothing from a damaged table is trusted; restores write back the bytes that were captured. Locks stay advisory hints, not a security boundary. Accepted limit: `.gitattributes` text rules still convert line endings (the repository's own setting).
- **Verification:** new tests `many_writers_share_one_table_file` (4 writers x 150 rounds, no lost claim, no damaged load, no leftover temp file), `damaged_table_is_set_aside_not_trusted`, `guard_excludes_a_second_holder`, `restore_is_byte_exact_whatever_autocrlf_says` (fails with the pin removed). Run folder: [`HistoryTest/runs/2026-12-22_093539Z_ide-app_5dfdf32`](../HistoryTest/runs/2026-12-22_093539Z_ide-app_5dfdf32/RUN.md) (core 536 passed, 0 failed, 6 ignored; webview unit 23; ui-smoke 236 passed, 0 failed). An earlier run, [`HistoryTest/runs/2026-12-22_093327Z_ide-app_eba6e6d`](../HistoryTest/runs/2026-12-22_093327Z_ide-app_eba6e6d/RUN.md), failed on one test that still expected the old behaviour and is kept. Windows recheck on the owner's PC pending.

## 2026-12-22 — Test rail reads untrusted program output while a run is going (plan SHP-8)
- **Type:** hardening (new feature with its own controls)
- **CVE / CWE / advisory:** none (first-party). CWE-79 (names only as React text), CWE-150 (escapes and control characters removed), CWE-400/CWE-770 (caps on line, tests, bytes, name and update rate), CWE-1333 (one pass, no regular expressions), CWE-117/CWE-532 (no output in the audit log). NIST SI-10; OWASP LLM01.
- **Severity:** no CVSS (new feature, no known vulnerability). KEV: no.
- **Affected:** `core/src/{test_rail,testparse,runner,localbox,localbox_win,container,codexbox}.rs`, `app/src-tauri/src/{run,agent,ade}.rs`, `app/src/components/{TestRail,RunView}.tsx`, `app/src/lib/testRail.ts`, `app/src/{App.tsx,ipc.ts}`.
- **What changed:** see `docs/features/test-rail.md`.
- **Why it is secure now:** the output is only counted, shortened and shown as text; it is never run, followed or given to the chat model by the rail. Accepted risk: a program under test can print fake results, so the verdict comes from the exit status alone. Formal compliance needs an assessment.
- **Verification:** ci.yml replay: core 532 passed, 0 failed, 6 ignored; webview unit 23 passed; ui-smoke 236 passed, 0 failed; shell fmt/clippy clean. No dependency changed, so the supply-chain job was not run. `HistoryTest/runs/2026-12-22_091627Z_ide-app_8badb87/`.

## 2026-12-22 — Settings check could be bypassed with a `commondir` file; linked worktrees allowed (plan SHP-3)
- **Type:** patch and hardening
- **CVE / CWE / advisory:** none (first-party); CWE-829, CWE-94, CWE-346, CWE-59
- **Severity:** no CVSS assigned. Staging a file or taking a checkpoint in a prepared folder made git run a program named in the hidden settings (reproduced with git 2.43.0; needs the person to open that folder; found in our own review, not known to be exploited). KEV: no.
- **Affected:** `core/src/scm.rs` (`Repo::open`), and with it source control, checkpoints and agent commits, in earlier versions.
- **What changed:** git reads its settings from where `.git/commondir` points, but the check read `.git/config` only. A `.git` folder with a `commondir` file is now refused. A `.git` *file* (linked worktree) is accepted only when the link holds in both directions; then the common folder's `config` and any `config.worktree` are checked. `extensions.worktreeConfig` stays refused, submodule roots too.
- **Why it is secure now:** the files checked are the files git reads, and a folder cannot attach itself to another repository. Accepted risk: check and use are separate steps, as before (CWE-367); formal compliance needs an assessment.
- **Verification:** `core/tests/agent_worktrees.rs` (`the_settings_check_covers_…`, `a_folder_cannot_attach_itself_…`); redirect confirmed with git 2.43.0. `HistoryTest/runs/2026-12-22_090521Z_ide-app_bdfc937/`.

## 2026-12-22 — Agent worktrees and overlap reports (plan SHP-3, SHP-4)
- **Type:** hardening (new features with their own controls)
- **CVE / CWE / advisory:** none (first-party). CWE-22/CWE-59/CWE-73 (folder computed from a recorded id, never a link, never a path from the webview), CWE-367 / NIST CP-9 (removal bound to the report shown), CWE-78/CWE-88/CWE-20 (argument lists, allow-listed names), CWE-918 (no LFS fetch), CWE-400 (caps), CWE-502/CWE-79 (plan files checked on load, shown as text), CWE-117/CWE-532 (fixed audit words).
- **Severity:** no CVSS (new features, no known vulnerability).
- **Affected:** `core/src/{agent_worktrees,overlap,agent_turn,scm}.rs`, `app/src-tauri/src/{worktrees,overlap,agent,scm,main}.rs`, `app/src/components/{WorktreesSection,OverlapSection,SourceControlView,Editor}.tsx`, `app/src/App.tsx`, `app/src/ipc.ts`.
- **What changed:** see `docs/features/agent-worktrees.md` and `docs/features/overlap-reports.md`.
- **Why it is secure now:** the app removes only checkouts it recorded making, and only after the person saw what would be lost. Accepted risks: plans are hints that any program of the same user can change; edits hidden from `git status` and a worktree open in another window are not detected. Formal compliance needs an assessment.
- **Verification:** `HistoryTest/runs/2026-12-22_090521Z_ide-app_bdfc937/`: core 521 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 227 passed, 0 failed; shell fmt/clippy clean. No dependency changed, so the supply-chain job was not run.

## 2026-12-22 — Likely secrets stay out of checkpoints; restore never loses an unsaved file (plan SHP-2)
- **Type:** patch and hardening
- **CVE / CWE / advisory:** none (first-party). CWE-538/CWE-312 (secrets copied into the local Git object database), CWE-367 (git gets an explicit file list; the person's answer is a list of names), CWE-22/CWE-59 (removals through the workspace handle), CWE-117 (names recorded as JSON), CWE-400 (names capped). NIST CP-9, CP-10, CM-7, SI-7.
- **Severity:** no CVSS scored; found in our own review, local app, not known to be exploited. KEV listed: no.
- **Affected:** `core/src/checkpoints.rs`, `core/src/agent_turn.rs`, `app/src-tauri/src/{checkpoints,agent,budget,main}.rs`, `app/src/components/CheckpointsSection.tsx`, `app/src/ipc.ts`.
- **What changed:** untracked files with secret-like names are never read into git storage unless the person picks them for one checkpoint. A restore no longer uses `reset --hard`: it changes only files the safety checkpoint holds, never removes a likely secret, and names what it left alone. Before, an ignored file that the checkpoint or its commit also held was overwritten without a copy.
- **Why it is secure now:** left-out files are taken off the list before git hashes anything (checked in the object store), and every path a restore would write or remove is compared with what was saved first, failing towards "leave it". This narrows the accepted risk of 2026-12-21; what remains: recognition goes by name, so a password in an ordinary untracked file is still stored, and older checkpoints may hold secrets until Git prunes them. Formal compliance needs an assessment.
- **Verification:** ci.yml replay: core 509 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 214 passed, 0 failed; shell fmt/clippy clean. No dependency changed, so the supply-chain job was not run. Every new guard was removed in turn and a test failed each time. `HistoryTest/runs/2026-12-22_085955Z_ide-app_2d05cb1/`.

## 2026-12-22 — Publishing from the workspace (plan CSH-23, rest)
- **Type:** hardening (new feature with its own controls)
- **CVE / CWE / advisory:** none (first-party). CWE-200/CWE-532/CWE-798 (cleaning by `nexus-share`, a second search that blocks, findings without text, uncleaned copy deleted), CWE-22/CWE-59/CWE-367 (sources confirmed inside the folder, links refused, checks repeated on confirm), CWE-78/CWE-88 (argument vector, allow-lists, no leading dash), CWE-426/CWE-427/CWE-732 (program from the OS dialog or absolute PATH entries, never from the open folder), CWE-400 (time, output, size caps), CWE-345/CWE-347 (own verifier on the result), CWE-377 (private temporary folder), CWE-209 (fixed messages). NIST SI-7, SI-10, AC-6, AU-2; OWASP LLM02, LLM06.
- **Severity:** no CVSS (new feature, no known vulnerability).
- **Affected:** `core/src/community_publish.rs`, `core/src/community.rs`, `core/src/lib.rs`, `app/src-tauri/src/community_publish.rs`, `app/src-tauri/src/main.rs`, `app/src/components/PublishPanel.tsx`, `app/src/components/CommunityPanel.tsx`, `app/src/ipc.ts`.
- **What changed:** see `docs/features/community-panel.md`.
- **Why it is secure now:** nothing is final before the person confirms a review of exactly that package, and nothing is sent before a separate click that names the gateway. Accepted risks: secret detection works on patterns and cannot be complete; a draft left by a forced exit is removed only after 24 hours; on Windows the program's file rights are not checked. Formal compliance needs an assessment.
- **Verification:** full ci.yml replay green (core 480, shell 5, webview 19, UI smoke 187/187, npm audit gate, cargo audit without vulnerabilities) and the publish tests with the real `nexus-share` and a real Go hub 9/9. `HistoryTest/runs/2026-12-22_080046Z_community_62e10d9/`.

## 2026-12-22 — Secret redactor could panic on long multi-byte text
- **Type:** patch
- **CVE / CWE / advisory:** none (first-party); CWE-248, CWE-400
- **Severity:** no CVSS assigned; local denial of service of one action (for example saving a chat holding such text), no data exposure. KEV: no.
- **Affected:** `core/src/secret_redactor.rs` (transcript redactor, and now the publish check).
- **What changed:** the 8 KiB span caps are moved back to a character boundary before the text is cut.
- **Why it is secure now:** no byte offset that reaches a slice can lie inside a character; test `long_multibyte_text_never_panics`.
- **Verification:** as above.

## 2026-12-22 — Chat agent path locks, opt-in automatic checkpoints, budget and folder-switch fixes (plan SHP-1, SHP-2, SHP-14)
- **Type:** patch and hardening
- **CVE / CWE / advisory:** none (first-party). CWE-770/CWE-400 (budget undercount), CWE-367 (proposals carried into another folder; `budget_set` race), CWE-362/CWE-833 (locks before proposals and writes, never waiting), CWE-538 / NIST CM-7 (automatic checkpoints opt-in per folder), CWE-20/CWE-22 (only paths the tools accept reach the lock table), CWE-117/CWE-532 (fixed audit words).
- **Severity:** no CVSS scored; faults found in our own review, local app, not known to be exploited. KEV listed: no.
- **Affected:** `core/src/{agent_turn,agent,agent_locks,checkpoints}.rs`, `app/src-tauri/src/{agent,budget,checkpoints,locks,main}.rs`, `app/src/components/CheckpointsSection.tsx`, `app/src/ipc.ts`.
- **What changed:** (1) budget tokens are counted per model step and a turn answered by tool calls only is spent even if a later step is refused; before, a token limit missed most of a tool-using turn's use. (2) Proposed changes of a running turn are dropped when the person opened another folder meanwhile; before, they appeared in the new folder and could be accepted there. (3) The chat agent respects other agents' path locks. (4) Automatic checkpoints, off by default.
- **Why it is secure now:** limits match what is sent (estimate); a proposal can only be accepted in the folder it was made for; approvals, confinement and the version check are unchanged. Accepted risks: locks are advisory and fail open on a damaged table; with the switch on, untracked files that Git does not ignore (an unignored `.env`) enter the local object store and stay there until Git prunes them. Formal compliance needs an assessment.
- **Verification:** ci.yml replay: core 492 passed 0 failed 6 ignored, shell fmt/clippy clean, webview 19/19, ui-smoke 206/206. No dependency changed, so the supply-chain job was not run. Fix (2) and the `budget_set` order have no automated test (Tauri shell). `HistoryTest/runs/2026-12-22_080837Z_ide-app_f10731d/`.

## 2026-12-22 — Path locks, review notes and task budget wired into the app (plan SHP-1, SHP-6, SHP-14 UI)
- **Type:** hardening (UI and shell wiring of existing core controls)
- **CVE / CWE / advisory:** none (first-party). NIST AC-3/AC-6 (force unlock, budget extend and resume pass the person actor only from the person's own panel; no agent tool maps to these commands), CWE-400/CWE-770 (`agent_send` reserves a budget turn before dispatch and refuses over budget), CWE-20 (budget limits range-checked in the shell; paths, notes and ids re-checked in the core), CWE-362 (one lock-table read-modify-write per process), CWE-79 (holder ids, paths, reasons, notes, quotes and prompts rendered as React text), NIST AC-3 (a review batch is never typed into the chat while an approval card waits; it is only offered for Copy), CWE-117/CWE-532 (fixed audit words: `agent-lock`, `review-note`, `budget`).
- **Severity:** no CVSS (new feature, no known vulnerability).
- **Affected:** `app/src-tauri/src/{locks,review,budget}.rs`, `app/src-tauri/src/agent.rs` (budget hook), `app/src-tauri/src/main.rs`, `app/src/components/{PathLocksPanel,ReviewNotesPanel,BudgetBar,DiffReview,ChatView,AgentWorkspaceView}.tsx`, `app/src/ipc.ts`.
- **What changed:** see the "In the app" parts of `docs/features/agent-path-locks.md`, `review-notes.md`, `task-budgets.md`.
- **Why it is secure now:** the person, and only the person's UI, can break another agent's lock or raise a budget; budget checks happen before a prompt leaves the machine; review text from files cannot become markup in the app. Accepted risks: budget tokens are an estimate (no usage reports from gateways yet); the IDE's own chat agent does not claim locks yet. Formal compliance needs an assessment.
- **Verification:** full ci.yml replay (core fmt/clippy/test 465 passed 0 failed; shell fmt/clippy clean; webview npm test 19/19, build ok, ui-smoke 194/194 incl. 16 new checks). `HistoryTest/runs/2026-12-22_073833Z_ide-app_87f9284/`.

## 2026-12-22 — Community hub view and workspace installs (plan CSH-23, part)
- **Type:** hardening (new feature with its own controls)
- **CVE / CWE / advisory:** none (first-party). CWE-345/CWE-347 (CID recomputed over RFC 8785 bytes, Ed25519 signature checked, manifest re-fetched inside the install command), CWE-494 (per-file SHA-256 and size), CWE-22/CWE-59/CWE-73 (allow-listed paths, links refused, cap-std writes, folder from the OS dialog), CWE-79 (plain-text README), CWE-400/CWE-770 (answer, manifest, file caps; one install at a time), CWE-117/CWE-532 (fixed audit words). OWASP LLM06 / NIST AC-6 (nothing run, scripts need a tick, MCP servers never started).
- **Severity:** no CVSS (new feature, no known vulnerability).
- **Affected:** `core/src/community.rs`, `core/src/workspace.rs`, `core/src/lib.rs`, `app/src-tauri/src/community.rs`, `app/src-tauri/src/main.rs`, `app/src/components/CommunityPanel.tsx`, `app/src/ipc.ts`, `app/src/App.tsx`.
- **What changed:** see `docs/features/community-panel.md`.
- **Why it is secure now:** nothing reaches the workspace unless the manifest's CID and signature verify and every file matches its signed hash. Accepted risk: the ML-DSA-65 half of hybrid signatures is not checked in the IDE (`TODO(security)`); NEXUS checks it on fetch. Formal compliance needs an assessment.
- **Verification:** ci.yml replay: core fmt/clippy/tests 465 passed 0 failed, shell fmt/clippy clean, webview tests + build pass, UI smoke 178/178. HistoryTest run folder for this change (area `community`).

## 2026-12-22 — A2A adopt from a hub directory (plan A2A-4a, IDE side)
- **Type:** hardening (new opt-in feature with its own controls)
- **CVE / CWE / advisory:** none (first-party). CWE-347 (directory signed with the hub's pinned Ed25519 key), CWE-294/CWE-613 (expiry, at most 2 h validity, at most 5 min future issue time), CWE-345 (the shell re-reads the signed list; the webview sends only hub, member id and name), CWE-20/CWE-150 (entries re-checked, names cleaned), CWE-79 (names rendered as text).
- **Severity:** no CVSS (new feature, no known vulnerability).
- **Affected:** `core/src/a2a.rs`, `app/src-tauri/src/a2a.rs`, `app/src/components/A2APanel.tsx`, `app/src/ipc.ts`.
- **What changed:** see `docs/features/a2a-dispatch.md` (step 5, threat table).
- **Why it is secure now:** a member joins the allow-list only when the hub's signed, current list names it and the member's own card verifies with the listed key; trust in the hub is the person's choice (accepted risk: a pinned hub can list any member). Formal compliance needs an assessment.
- **Verification:** full ci.yml replay, all green: lib 447, `tests/a2a.rs` 6, UI smoke 174/174, `cargo audit` 0 vulnerabilities. `HistoryTest/runs/2026-12-22_040852Z_ide-ci_a18e3f7/`.

## 2026-12-22 — Review notes and task budgets (plan SHP-6, SHP-14)
- **Type:** hardening (new controls for agent review prompts and agent resource use)
- **CVE / CWE / advisory:** none (first-party). OWASP LLM01 / CWE-74 (quoted file lines flattened and fenced with a fence longer than any backtick run, labelled as file text), CWE-22/CWE-73 (note paths allow-listed), CWE-20/CWE-117 (control characters dropped, ids allow-listed), CWE-400/CWE-770 (note, prompt, helper-count and depth caps; budgets checked before dispatch), CWE-190 (saturating counters). NIST AC-3 (review batches never typed into an agent asking the person), AC-6 (only the person extends or resumes a budget).
- **Severity:** no CVSS (new feature, no known vulnerability).
- **Affected:** `core/src/review_notes.rs`, `core/src/budgets.rs`, `core/src/lib.rs`.
- **What changed:** see `docs/features/review-notes.md` and `docs/features/task-budgets.md`.
- **Why it is secure now:** untrusted file text cannot break out of its block in the review prompt, and agents can spend a budget but never raise it. The fence does not stop a model from being persuaded by quoted text; tool calls keep their approvals. Formal compliance needs an assessment.
- **Verification:** core CI replay (fmt, clippy -D warnings, test --locked): lib 447 passed, 0 failed; 10 new tests. `HistoryTest/runs/2026-12-22_035640Z_ide-core_83f4d17/`.

## 2026-12-21 — Agent path locks and turn checkpoints (plan SHP-1, SHP-2)
- **Type:** hardening (new controls against lost updates between agents and for recovery of agent turns)
- **CVE / CWE / advisory:** none (first-party). CWE-362/CWE-367 (claims + `may_write` before agent writes; checkpoint capture never writes the person's index), CWE-833 (a wait that would close a wait-for cycle is refused), CWE-22/CWE-20/CWE-59 (path and id allow-lists; restore removals through the cap-std root handle, links never followed), CWE-88/CWE-117 (labels and branch text only on git's stdin, flattened and capped), CWE-829/CWE-78 (git with hooks, fsmonitor, protocols, ext diff and textconv off; risky `.git/config` refused), CWE-400 (claim, lease, waiter, table-size and untracked-file caps), CWE-377 (CSPRNG temp index names), CWE-502 (persisted lock table re-validated). NIST AC-3 (only the person can force unlock), AU-2 (lock events), CP-9/CP-10 (checkpoint and safety checkpoint before restore).
- **Severity:** no CVSS (new feature, no known vulnerability).
- **Affected:** `core/src/agent_locks.rs`, `core/src/checkpoints.rs`, `core/src/scm.rs` (`run_env`), `core/src/workspace.rs` (`remove_file`), `core/src/lib.rs`.
- **What changed:** see `docs/features/agent-path-locks.md` and `docs/features/turn-checkpoints.md`.
- **Why it is secure now:** both modules validate every input from the webview or model output before use, refuse instead of guessing, and keep the person in control of destructive steps (force unlock, restore). Locks are advisory for cooperating agents and are not a security boundary. Accepted risk: untracked, not-ignored files (for example an unignored `.env`) are stored in the local Git object database by a checkpoint; documented in the feature page. Formal compliance needs an assessment.
- **Verification:** core CI replay (fmt, clippy -D warnings, test --locked): lib 437 passed, 0 failed; 16 new tests. `HistoryTest/runs/2026-12-21_100002Z_ide-core_e87b7a9/`. Shell and supply-chain jobs not re-run (inputs unchanged; see the run's NOTES.md).

## 2026-12-21 — A2A dispatch to outside agents, opt-in (plan A2A-3)
- **Type:** hardening (new opt-in network feature built with its controls)
- **CVE / CWE / advisory:** none (first-party feature). CWE-345/CWE-347 (pinned Ed25519 card signature, JWS EdDSA over RFC 8785), CWE-918/CWE-601 (JSON-RPC only on the card's host, no redirects), CWE-319/CWE-295 (https only; http only to loopback; certificate checks on), CWE-598/CWE-20 (no credentials, fragments or control characters in addresses), CWE-522/CWE-532/CWE-798 (tokens only from `NEXUS_A2A_TOKEN_*` env vars, never stored, returned or logged), CWE-74/CWE-79/CWE-150 and OWASP LLM01 (remote text cleaned, capped, labelled untrusted, rendered as text, only ever a model-actor note), CWE-400/CWE-770 (4 MiB answer cap, timeouts, 64 KiB task, 64 agents), CWE-59/CWE-732 (allow-list read capped without links, written atomically owner-only), CWE-1188 / NIST CM-7, SC-7 (off by default, off in Offline Mode), NIST AC-6 (remote agent can never approve, record or finish), NIST AU-3/CWE-117 (fixed-word audit lines).
- **Severity:** no CVSS (new feature, no known vulnerability).
- **Affected:** `core/src/a2a.rs`, `core/src/lib.rs`, `app/src-tauri/src/a2a.rs`, `app/src-tauri/src/main.rs`, `app/src/components/A2APanel.tsx`, `app/src/components/AgentWorkspaceView.tsx`, `app/src/ipc.ts`.
- **What changed:** the person can hand one Agent workspace item to an allow-listed A2A 1.0 agent and answer its write questions; see `docs/features/a2a-dispatch.md`.
- **Why it is secure now:** the feature is off unless switched on and NEXUS says it is online; an agent is trusted only through a key the person pins, re-checked on every call; the token cannot be sent to a host other than the verified card's; remote output has no authority on the board; a write runs remotely only after the person approves the exact approval id and arguments hash they were shown. Formal compliance needs an assessment.
- **Verification:** `HistoryTest/runs/2026-12-21_041833Z_ide-core_ec45035/` (core fmt/clippy/test: lib 421 + A2A 5 passed, 0 failed; includes wrong-key, foreign-RPC-host, Offline-Mode-on, unreachable-runtime, non-loopback-runtime, missing-token and bad-allow-list cases), `2026-12-21_041854Z_ide-shell_ec45035/` (Tauri clippy clean), `2026-12-21_041855Z_ide-webview_ec45035/` (ui-smoke 172/172: markup in remote text not executed, approval quotes id + SHA-256), `2026-12-21_042043Z_ide-supply-chain_ec45035/` (npm audit gate passed; cargo audit no vulnerabilities). gitleaks on the runs and the commits: clean.

## 2026-12-20 — nexus-sbom CLI and release provenance wiring (audit item #16)
- **Type:** hardening (closes the generation half of audit item #16 "Signed Release Checksums & SBOMs")
- **CVE / CWE / advisory:** CWE-345/CWE-347 (verification pins the embedded Ed25519 key and re-hashes every subject — delegated to `core::sbom`), CWE-20 (unknown subcommand / missing required flag → usage error, never a guess), CWE-770 (artifact count bounded at 4096), CWE-798/CWE-321 (CI signing seed supplied from a repository secret, never committed or placed in a variable), CWE-276/CWE-200 (key file written `umask 077` + `chmod 600` in a run-scoped temp dir outside the uploaded asset directory, deleted after use; never uploaded), CWE-532/CWE-209 (signing key and seed never written to stdout/stderr; only the public key is emitted), CWE-190 (binary exit code clamped). NIST SP 800-53 SI-7 (integrity), SA-12 / SR-3 / SR-4 (supply-chain provenance), IA-5 (key management); SLSA build provenance; FIPS 186-5 (Ed25519), FIPS 180-4 (SHA-256). No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The gap: releases attached bare archives with no signed, machine-checkable provenance a consumer could verify; only `SHA256SUMS` (unsigned) existed.
- **Affected:** `core/src/sbom_cli.rs`, `core/src/bin/nexus-sbom.rs`, `core/src/lib.rs`, `core/src/sbom.rs` (added `verifying_key_from_b64`), `.github/workflows/release.yml` (`attach-release` job).
- **What changed:** added the tested `nexus-sbom` CLI (`attest`/`verify`) over the existing provenance library and wired the release workflow to produce and upload a signed provenance + SBOM when the signing secret is configured, skipping gracefully (SHA256SUMS still published) when it is not.
- **Why it is secure now:** all trust decisions (embedded-key pinning, signature verification, subject re-hashing, path confinement, size caps) are in the already-hardened `core::sbom` library; the CLI adds only bounded argument parsing that fails closed with a usage error, never prints key material, and bounds the artifact count. The CI seed is a repository secret; the materialized key file is owner-only, lives outside the uploaded asset dir, and is deleted after use, so the private seed is never published — only the pinnable public key is. The signing path runs only on tag builds (not PR CI); its correctness rests on the CLI's unit tests plus an end-to-end smoke test (attest → verify → tamper-detect) recorded below. Formal SLSA-level claims still require an assessed, hardened build platform.
- **Verification:** `cd core && cargo test --lib sbom_cli` — 8 passed, 0 failed; full lib 421 passed; `cargo test --doc` clean; `cargo clippy -p p2p-ide-core --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean; built `nexus-sbom` binary ran attest (exit 0) → verify (exit 0, "verified 3 subject(s)") → tamper → verify (exit 3, BadSignature). HistoryTest run folder: `HistoryTest/runs/2026-12-20_163005Z_sbom-cli_6735625/`.

## 2026-12-20 — SLSA provenance and SBOM (roadmap P12)
- **Type:** hardening (new control; closes a MISSING audit control, item #17, and the verification half of item #16)
- **CVE / CWE / advisory:** CWE-345 (insufficient verification of data authenticity — subjects re-hashed against a signed attestation), CWE-347 (improper signature verification — Ed25519, embedded-key-pinned, re-signed attestation rejected), CWE-20 (strict component/subject/purl/digest validation; floating `"latest"` version rejected), CWE-22/CWE-59 (relative-path confinement, symlink-refused reads), CWE-400/CWE-770 (streamed size caps, bounded parse and component/subject counts), CWE-330 (CSPRNG key seeds), CWE-276/CWE-367 (owner-only atomic key file), CWE-209/532/200 (no paths or secrets in errors). NIST SP 800-53 SI-7 (software/firmware/information integrity), SA-12 / SR-3 / SR-4 (supply-chain provenance and integrity); SLSA build provenance; in-toto Statement v1; CycloneDX 1.5; FIPS 186-5 (Ed25519), FIPS 180-4 (SHA-256). No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The gap: releases carried no machine-checkable component inventory and no signed, tamper-evident link between a published artifact and its build, so a swapped artifact or an unaccounted component went undetected.
- **Affected:** `core/src/sbom.rs` (p2p-ide-core); consumers are the (follow-up) release workflow and installer verification path.
- **What changed:** added a CycloneDX 1.5 SBOM generator and a signed SLSA/in-toto provenance attestation with a zero-trust, fail-closed verifier.
- **Why it is secure now:** an attestation is trusted only when its embedded key equals the consumer's pinned key AND its Ed25519 signature verifies over a domain-separated, length-prefixed pre-image, AND every named artifact on disk re-hashes to the attested SHA-256; component input is strictly validated (no floating versions, no fabricated hash for a local extension), path handling is confined and symlink-safe, reads and parses are bounded, and the signing key is owner-only. Formal SLSA-level or NIST compliance still requires an assessed, hardened build platform — these are controls, not a certification.
- **Verification:** `cd core && cargo test --lib sbom` — 16 passed, 0 failed; `cargo test --doc` clean; `cargo clippy -p p2p-ide-core --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean. HistoryTest run folder: `HistoryTest/runs/2026-12-20_160032Z_sbom_b8d309f/`.

## 2026-12-20 — Zero-trust startup integrity self-check (roadmap D08)
- **Type:** hardening (new control; closes a MISSING audit control, item #15)
- **CVE / CWE / advisory:** CWE-345 (insufficient verification of data authenticity — files re-hashed against a signed baseline), CWE-347 (signature verification — Ed25519, embedded-key-pinned, regenerated baseline rejected), CWE-494 (integrity check before trusting loaded files), CWE-22/CWE-59 (relative-path confinement, symlink-refused reads), CWE-400 (per-file/entry/size caps), CWE-209/532/200 (no paths or secrets in errors). NIST SP 800-53 SI-7 and SI-7(1) (software/firmware/information integrity and its verification), IA-9 (service identification/authentication); FIPS 186-5 (Ed25519), FIPS 180-4 (SHA-256). No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The gap: critical app files were loaded at startup with no check that they matched a trusted baseline, so tampering or substitution went undetected.
- **Affected:** `core/src/startup_integrity.rs` (p2p-ide-core); consumer is the (follow-up) app launch path.
- **What changed:** added a signed baseline manifest of critical files and a fail-closed startup verifier that checks the signature against the app's trusted key, then re-hashes every file and reports drift.
- **Why it is secure now:** the baseline's authenticity is pinned to a trusted public key (an attacker who tampers files and re-signs with their own key is rejected), every listed file is re-hashed and any mismatch fails the check closed, path handling is confined and symlink-safe, and reads are bounded. Formal compliance still requires independent assessment — these are controls, not a certification.
- **Verification:** `cd core && cargo test --lib startup_integrity` — 11 passed, 0 failed; `cargo test --doc` clean; `cargo clippy --lib --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean. HistoryTest run folder: `HistoryTest/runs/2026-12-20_154805Z_startup-integrity_a08c8bd/`.

## 2026-12-20 — Reproducible extension lockfiles (roadmap D08)
- **Type:** hardening (new control; closes a MISSING audit control, item #19)
- **CVE / CWE / advisory:** CWE-494 (download of code without integrity check — now version+SHA-256 pinned), CWE-345 (insufficient verification of authenticity — same-version hash mismatch is a distinct finding), CWE-829 (inclusion of functionality from an untrusted control sphere — pinned, verifiable set), CWE-20/CWE-400/CWE-694 (strict parsing, size/count caps, duplicate-id rejection), CWE-532/CWE-200/CWE-209 (ids-only output, fixed error messages). NIST SP 800-53 SI-7 (software/information integrity), CM-2 (baseline configuration); SSDF PS.2; SLSA; CISA Secure-by-Design. No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The gap: settings export recorded extension ids only, so an import could silently install a different or tampered build, and there was no way to verify an install against an expected set.
- **Affected:** `core/src/extension_lockfile.rs` (p2p-ide-core); consumers are the (follow-up) settings export/import path and app UI.
- **What changed:** added a lockfile that pins each registry extension's exact version + verified-`.vsix` SHA-256, with strict parse/validate, a pinned install plan, and a verify step that classifies drift and isolates same-version hash mismatches as integrity findings. Local side-loaded extensions are recorded as non-reproducible rather than pinned.
- **Why it is secure now:** an exported set can be reinstalled to the exact pinned versions, and the installer's existing published-hash + Ed25519-signature checks are backed by a machine-independent pin, so a registry substitution under the same version is detected; the lockfile and its diffs leak no secrets or paths, and parsing is bounded and strict. Formal compliance still requires independent assessment — these are controls, not a certification.
- **Verification:** `cd core && cargo test --lib extension_lockfile` — 10 passed, 0 failed; `cargo test --doc` clean; `cargo clippy --lib --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean. HistoryTest run folder: `HistoryTest/runs/2026-12-20_154004Z_ext-lockfile_04f7760/`.

## 2026-12-20 — Per-command risk classification badges (roadmap D04)
- **Type:** hardening (new advisory control; closes a MISSING audit control, item #11)
- **CVE / CWE / advisory:** CWE-1333 (no regex — linear scanning, no catastrophic backtracking), CWE-400 (bounded per-argument scan), CWE-532/CWE-200 (fixed static reason strings, no argument content echoed); NIST SP 800-53 AC-6 (least-privilege awareness; supports informed approval). This is a human-facing hint layered on the no-shell runner contract (CWE-78 is handled there, not here). No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release; advisory). The gap: the run-approval prompt showed only the raw argument list, with no summary of how risky a command is.
- **Affected:** `core/src/command_risk.rs` (p2p-ide-core); consumer is the (follow-up) app approval UI.
- **What changed:** added a conservative classifier that maps an argument list to `low`/`medium`/`high` with reasons, deny-by-default (unknown program / empty argv never `low`), so the person can give informed consent before approving a run.
- **Why it is secure now:** the classifier is read-only (no execution, no I/O), fails safe (unrecognised tools are flagged, not vouched for), has no ReDoS surface, and leaks no argument content in its reasons. It is explicitly advisory — the per-run human approval gate and the sandbox runner remain the enforcement boundary, so a `low` badge authorises nothing. Formal compliance still requires independent assessment — this is a control, not a certification.
- **Verification:** `cd core && cargo test --lib command_risk` — 15 passed, 0 failed; `cargo test --doc` clean; `cargo clippy --lib --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean. HistoryTest run folder: `HistoryTest/runs/2026-12-20_152855Z_command-risk_2f6703f/`.
## 2026-12-20 — Signed execution receipt archival (roadmap D04)
- **Type:** hardening (new control; closes a MISSING audit control, item #10)
- **CVE / CWE / advisory:** CWE-347 (improper verification of a cryptographic signature — now Ed25519-signed), CWE-345 (insufficient verification of data authenticity — hash chain + signer-id-binds-key), CWE-694 (length-prefixed, domain-separated pre-image prevents field-boundary ambiguity), CWE-532/CWE-200 (no secrets at rest: command redacted, output only digested), CWE-400 (bounded reads/record count), CWE-59/CWE-276/CWE-330 (key file: symlink-refused, 0600, CSPRNG seed), CWE-367 (caller-supplied time, no signing-time TOCTOU), CWE-209 (generic errors). NIST SP 800-53 AU-9 (protection of audit information), AU-10 (non-repudiation), IA-9 (service identification/authentication), SC-12/SC-28 (key establishment & data at rest); FIPS 186-5 (Ed25519), FIPS 180-4 (SHA-256). No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The gap: there was no durable, verifiable record that a given command ran with a given outcome, so execution history was neither tamper-evident nor attributable.
- **Affected:** `core/src/exec_receipt.rs` (p2p-ide-core); consumers are the (follow-up) app runner/receipts UI.
- **What changed:** added signed, SHA-256 hash-chained, append-only execution receipts. Each record is signed with Ed25519 over a domain-separated, length-prefixed pre-image that includes the previous chain hash; `open`/`verify_file` verify the whole chain end to end and fail closed on any break; `verify_file_signed_by` pins an archive to a known signer. The signing key is persisted owner-only, created atomically, and never read through a symlink.
- **Why it is secure now:** a reader can prove which identity attested each record (non-repudiation) and that no record was inserted, removed or reordered (tamper evidence); a broken record cannot be masked by appending fresh self-consistent records because `open` refuses to continue a broken chain; the command is redacted and output is only digested, so no secret is stored; every read is bounded and the key file is owner-only with a CSPRNG seed. Formal compliance still requires independent assessment — these are controls, not a certification.
- **Verification:** `cd core && cargo test --lib exec_receipt` — 14 passed, 0 failed; `cargo test --doc` clean; `cargo clippy --lib --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean. HistoryTest run folder: `HistoryTest/runs/2026-12-20_152206Z_exec-receipt_17a5a63/`.

## 2026-12-20 — One-click mission snapshot rollback (roadmap D02)
- **Type:** hardening (new control; closes a MISSING audit control, item #3)
- **CVE / CWE / advisory:** CWE-367 (restore writes are version-checked so a concurrent/manual edit is reported, not clobbered — the integrity gap being closed), CWE-22/CWE-59 (path confinement, via `Workspace`), CWE-400/CWE-770 (bounded file count + byte budget), data-integrity (byte-for-byte capture/restore); NIST SP 800-53 CM-3/CM-5 (reviewed, reversible change), SC-5 (resource availability), SI-10 (input validation). No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The gap: an Autopilot/Auto-Improve mission could change many files with no single-action undo, so a bad mission had to be unwound file-by-file.
- **Affected:** `core/src/mission_snapshot.rs` (p2p-ide-core); consumers are the (follow-up) app mission UI.
- **What changed:** added labelled capture of the pre-mission workspace state (explicit file set or bounded tree scan) and a one-call restore that reverts/recreates files to the snapshot, version-checked, reporting conflicts, mission-created files (core cannot delete) and errors.
- **Why it is secure now:** every read/write is confined and version-checked by the workspace; a developer's edit made during the restore is reported as a conflict rather than overwritten; capture and restore are bounded; the report's `is_clean()` is false while anything (conflicts, created-since, errors) remains, so the UI cannot present an incomplete rollback as complete. Formal compliance still requires independent assessment — these are controls, not a certification.
- **Verification:** `cd core && cargo test --lib mission_snapshot` — 7 passed, 0 failed; `cargo test --doc` clean; `cargo clippy --lib --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean. HistoryTest run folder: `HistoryTest/runs/2026-12-20_151029Z_mission-snapshot_5b21c2d/`.

## 2026-12-20 — Per-hunk edit acceptance & undo-after-accept (roadmap D03)
- **Type:** hardening (new control; closes two MISSING audit controls, items #1/#2)
- **CVE / CWE / advisory:** CWE-367 (version-checked write and undo so a concurrent/manual edit is never clobbered — the integrity gap being closed), CWE-22/CWE-59 (path confinement, enforced by `Workspace::write_text`), CWE-400 (bounded diff size + bounded snapshot memory), CWE-1333 (linear/bounded-DP matching, no backtracking regex), data-integrity (lossless line-terminator handling); NIST SP 800-53 SI-10 (input validation), SC-5 (resource availability), CM-3/CM-5 (reviewed, reversible change). No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The underlying gap: a developer could only accept an agent change whole-file and could not roll it back, so a bad accepted write had no safe undo.
- **Affected:** `core/src/edit_hunks.rs` (p2p-ide-core); the whole-file accept path in `core/src/agent.rs` is unchanged and still available.
- **What changed:** added line-level hunking, selective application, and a bounded in-memory undo snapshot store whose restore is gated on the file still being exactly what the accept produced.
- **Why it is secure now:** partial acceptance and undo both write only through the confined, version-checked workspace path; undo refuses (Conflict) rather than overwrite a later edit; application is byte-for-byte lossless; all work is bounded. Formal compliance still requires independent assessment — these are controls, not a certification.
- **Verification:** `cd core && cargo test --lib edit_hunks` — 9 passed, 0 failed; `cargo test --doc` clean; `cargo clippy --lib --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean. HistoryTest run folder: `HistoryTest/runs/2026-12-20_145434Z_perhunk_1318ca5/`.
## 2026-12-20 — Supply-chain & CVE diff gate hardening (roadmap D03/P08)
- **Type:** hardening + new control (fixes a bypassed detection rule and replaces a data-less "CVE gate" STUB; closes audit item #8)
- **CVE / CWE / advisory:** CWE-78 (download piped to interpreter — the bypass being fixed), CWE-494 (code download without integrity check), CWE-95 (dynamic eval), CWE-250 (container privilege), CWE-798/CWE-312 (secret in source), CWE-1104 (unpinned component), CWE-1035/CWE-937 (known-vulnerable component), CWE-345/CWE-494 + CWE-208 (advisory-DB integrity via constant-time SHA-256), CWE-117/CWE-116 (advisory-text injection), CWE-400/CWE-1333 (bounded, regex-free matching); NIST SP 800-161 (C-SCRM), SI-7 (software integrity), SSDF PW.4/RV.1. No CVE (first-party control gap). No invented IDs or scores.
- **Severity:** no CVSS assigned (first-party, pre-release). Practical impact of the fixed bypass: an agent-proposed `curl … | sudo bash` or `bash <(curl …)` installer slipped past the gate's one High rule; the CVE path previously flagged nothing because it held no data.
- **Affected:** `core/src/supply_chain_gate.rs` (p2p-ide-core); consumers are the (follow-up) app Accept-and-save dialog.
- **What changed:** (1) `UIDE-SC-02` now tokenises the shell pipeline (stripping `sudo`/`env`/path/flags, basenaming absolute-path interpreters) and detects process substitution `<(…)`, command substitution `$(…)`/backticks and PowerShell `iex (iwr …)`, catching every bypass the audit listed while not flagging local pipes. (2) New `scan_dependencies_against_db` matches declared Cargo/npm dependencies against an operator-supplied advisory DB whose bytes are SHA-256-verified (constant-time) before use; fail-closed on an unparseable advised version. (3) Advisory text is sanitised; per-line and line-count work is bounded.
- **Why it is secure now:** remote-code-install detection is no longer defeated by trivial obfuscation; the gate now carries real, integrity-checked advisory data instead of five substrings; the DB cannot be silently tampered with (digest mismatch rejects it); and the matcher reports, rather than skips, versions it cannot prove safe. Formal compliance (e.g. a STIG/NIST assessment) still requires independent review — these are controls, not a certification.
- **Verification:** `cd core && cargo test --lib supply_chain_gate` — 10 passed, 0 failed; `cargo clippy --lib --all-targets -- -D warnings` clean; `cargo fmt -p p2p-ide-core -- --check` clean. HistoryTest run folder: `HistoryTest/runs/2026-12-20_144404Z_supply-chain_44db512/`. CVE check of deps: run `cargo audit` in CI (RustSec); no live lookup was performed in the build container.

## 2026-12-20 — Pre-commit secret & key redaction check (roadmap D02)
- **Type:** hardening (new feature with security controls; closes a MISSING roadmap/audit control, audit item #6)
- **CVE / CWE / advisory:** CWE-312 / CWE-540 (secret committed to a repository), CWE-532/CWE-200 (secret in a finding/log), CWE-693 (protection mechanism failure / unsafe default), CWE-1333 (ReDoS), CWE-400 (resource exhaustion); NIST SP 800-53 SC-28 (protection of information at rest), SI-10 (input validation), CISA Secure-by-Design. No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). Committing an API key or private key into git history is a high-impact exposure; this is the gate that prevents it from the IDE.
- **Affected:** `core/src/precommit_secret_scan.rs` (new); `core/src/scm.rs` (added read-only `staged_diff` + `ScmError::SecretsStaged`). Previously the only secret rule (`supply_chain_gate`'s PEM substring) was not wired into the commit path.
- **What changed:** `scan_diff` reads the staged diff and reuses `secret_redactor` (the single detector) to flag secrets on added lines (two passes: per-line for precise locations, whole-added-block for multi-line PEM). `guarded_commit` refuses the commit (`ScmError::SecretsStaged`) when a secret is found, unless the caller passes `SecretPolicy::AllowWithOverride` recording the person's informed decision. Findings carry only the kind and a redactor-masked preview; the raw secret is never copied out. `Repo::staged_diff` runs `git diff --cached -U0` with the module's existing hardening.
- **Why it is secure now:** a secret staged for commit is detected and the commit is refused by default (SC-28 / CWE-312); the gate fails closed on any scan or git error rather than allowing the commit (CWE-693); detection is linear and regex-free (CWE-1333) and bounded (CWE-400); no secret reaches a finding or log (CWE-532/200). Detection stays DRY — one detector in `secret_redactor`, so there is nothing to drift.
- **Accepted / open risk:** (1) added lines only — it does not find a secret already in history or inside a binary blob; pair with server-side scanning and `gitleaks` in CI. (2) Known shapes only (what `secret_redactor` recognises); a bespoke format passes. (3) `AllowWithOverride` is a human decision for deliberate fixtures; the UI must show the findings first and record the choice — the gate never auto-redacts a file, it blocks and reports. (4) Wiring the Source Control commit button to `guarded_commit` is an `app/src-tauri` follow-up (cannot build headless); the core gate behaviour is what is verified here.
- **Verification:** `cargo test precommit_secret_scan` in `core/` — 9 passed, 0 failed (pure-scanner cases incl. multi-line PEM and the findings cap, plus two end-to-end tests against real git proving `guarded_commit` blocks a staged token then allows with override, and allows a clean change). HistoryTest run folder linked in the CHANGELOG entry. `cargo fmt --check` and `cargo clippy --lib --all-targets -- -D warnings` clean. No new dependency; `cargo audit` on `core/` recommended as the standing SCA gate.
## 2026-12-20 — Per-workspace lock & multi-window lease (roadmap D01)
- **Type:** hardening (new feature with security controls; closes a MISSING roadmap/audit control, audit item #12)
- **CVE / CWE / advisory:** CWE-367 (TOCTOU lost update — the gap being closed), CWE-362 (race on the claim), CWE-667 (improper locking / unsafe default), CWE-59 (link following), CWE-400 (resource exhaustion), CWE-330 (insufficiently random values), CWE-532/CWE-200 (sensitive data in a file); NIST SP 800-53 SC-5 (resource availability), AC-3 (access coordination), CISA Secure-by-Design. No CVE (first-party design gap). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The underlying gap (two windows writing one folder) is a data-integrity/lost-update risk, especially with an agent writing in one window.
- **Affected:** `core/src/workspace_lock.rs` (new). No prior lock existed.
- **What changed:** added a per-workspace advisory lease in the app `data_dir` (shared across windows), keyed by a SHA-256 path hash. `acquire` claims via `create_new` (O_EXCL) so only one window wins; a live holder (renewed within `LEASE_TTL_SECS` = 30 s) makes others `Busy`; a stale or corrupt lease (crashed holder) is removed and re-claimed. `renew` re-checks ownership before writing and returns `Busy` if taken over; `release` re-checks ownership before removing. Reads are symlink-refused and byte-bounded; the window id is 128 bits from `getrandom`; record writes are atomic (temp + rename). Only a path hash, pid, random id and two timestamps are stored.
- **Why it is secure now:** mutual exclusion rests on the kernel's O_EXCL create, not a check-then-create (CWE-362); every uncertain state fails closed — no second writer is admitted on a read/parse error, and a window that lost the lease learns so on its next `renew` (CWE-667); a crashed holder cannot lock the folder forever because the TTL governs takeover (SC-5); the lease file is never followed through a symlink (CWE-59) and never grows unbounded (CWE-400); window ids are unguessable (CWE-330); and no path, user name or secret is written (CWE-532/200). The underlying lost-update risk (CWE-367) is mitigated by coordinating this app's windows before they open a folder for writing.
- **Accepted / open risk:** (1) **advisory, not mandatory** — it coordinates this app's own windows only; another process can still write to the folder. (2) **Best-effort takeover race** — the claim is atomic but stale-lease takeover (remove + re-claim) has a tiny two-winner window for a *just-expired* lease; the loser detects it on its next `renew` and must drop to read-only. Mitigation: renew well inside the TTL. (3) **Single machine** — networked/shared file systems (unreliable `rename` atomicity and clocks) are out of scope. (4) Wiring `acquire`/`renew`/`release` into the window lifecycle lives in `app/src-tauri` and is a follow-up; the library behaviour is what is verified here.
- **Verification:** `cargo test workspace_lock` in `core/` — 10 passed, 0 failed (acquire/Busy, re-acquire, stale takeover, renew-blocks-takeover, release, renew-after-takeover fail-closed, independent per-folder leases, corrupt-file-as-stale, clock-backwards-never-stale, 128-bit id). HistoryTest run folder linked in the CHANGELOG entry. `cargo fmt --check` and `cargo clippy --lib --all-targets -- -D warnings` clean. No new dependency; `cargo audit` on `core/` recommended as the standing SCA gate.

## 2026-12-20 — Gitignore-aware fast file indexing (roadmap D02)
- **Type:** hardening (new feature with security controls; closes a MISSING roadmap/audit control, audit item #13)
- **CVE / CWE / advisory:** CWE-1333 (inefficient regular-expression complexity / ReDoS, avoided by construction), CWE-400/CWE-770 (resource exhaustion / allocation without limits), CWE-22/CWE-59/CWE-367 (path traversal, link following, TOCTOU — inherited controls); NIST SP 800-53 SC-5 (resource availability), SI-10 (input validation), CISA Secure-by-Design. No CVE (first-party design gap, not a dependency flaw). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). The index feeds the open-file picker, search scoping and agent context, so an unbounded or traversing implementation would be a DoS and secret-exposure surface; this implementation is bounded and confined.
- **Affected:** `core/src/file_index.rs` (new). No prior implementation existed (`gitignore` appeared only in `docs/`/`site/`).
- **What changed:** added `Gitignore` (compiles `.gitignore` patterns, `is_ignored` with last-match-wins) and `build(ws, max_files)` (one confined walk returning the non-ignored files). Glob matching is a hand-written linear two-pointer scan with a single `*`-backtrack pointer and a compile-time cap on `**` tokens — **no regular-expression engine**, so adversarial patterns cannot backtrack catastrophically. Hard caps: `MAX_INDEX_FILES` 50k, `MAX_PATTERNS` 10k, `MAX_GITIGNORE_BYTES` 256 KiB/file, `MAX_PATTERN_BYTES`, `MAX_SEGMENTS`, `MAX_COMPONENT_BYTES`, `MAX_DOUBLESTAR`. The walk is iterative, always prunes `.git`, prunes every ignored directory without descending, and never descends symlinks; all reads go through the `workspace.rs` cap-std root handle.
- **Why it is secure now:** ReDoS is impossible because there is no backtracking regex and `**` branching is bounded (CWE-1333); memory and time are bounded by explicit caps (CWE-400/770, SC-5); path confinement, symlink non-following and TOCTOU safety are inherited unchanged from `workspace.rs` (CWE-22/59/367); pruning an ignored directory's whole subtree means a `!` re-include inside it cannot resurface a file (matches git's parent-exclusion rule) and an ignored secret stays out of every picker that uses the index.
- **Accepted / open risk:** (1) it implements the common documented subset of gitignore(5); the most exotic corners may differ from `git check-ignore`, so the index is an editor convenience, never an authority on what git tracks. (2) It does not read `.git/info/exclude`, the global excludes file, or `core.excludesFile` (git config, out of scope for a working-tree index). (3) It is a point-in-time snapshot; callers re-run or watch to stay fresh.
- **Verification:** `cargo test file_index` in `core/` — 16 passed, 0 failed (includes a hostile all-`*` pattern against a long non-matching component that must return promptly, and the `**`-cap compile rejection). HistoryTest run folder linked in the CHANGELOG entry. `cargo fmt --check` and `cargo clippy --lib --all-targets -- -D warnings` clean. No new dependency, so no new CVE surface; `cargo audit` on `core/` recommended as the standing SCA gate.

## 2026-12-20 — Transcript secret & API-key redactor (roadmap D05)
- **Type:** hardening (data-at-rest minimisation; closes a MISSING roadmap/audit control)
- **CVE / CWE / advisory:** CWE-312 (cleartext storage of sensitive info), CWE-532 (sensitive info in a stored file/log), CWE-200, CWE-1333 (ReDoS — avoided by construction), CWE-400 (bounded scan), CWE-20; NIST SP 800-53 SC-28/AU-9/SI-12; OWASP ASVS V7.1/V9. No CVE (first-party design gap, not a dependency flaw). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). Audit item #7; the matching MISSING control was that saved chats were never redacted.
- **Affected:** `core/src/secret_redactor.rs` (new); `core/src/chats.rs` (`ChatStore::save`).
- **What changed:** added `secret_redactor::redact`, which masks well-known secret shapes (PEM private-key blocks; GitHub/GitLab/Slack/Google/AWS/OpenAI-style tokens; JWTs; `Bearer` tokens; `key=value` assignments to sensitive key names) with `[REDACTED:<kind>]` and returns per-kind counts carrying no secret material. Every detector is a single left-to-right linear scan (no regex engine, no backtracking); each candidate scan is bounded by `MAX_SPAN=8192`. `ChatStore::save` now redacts every message and a caller-supplied title (clamped to 120 chars to preserve the title invariant) before the transcript is written to disk.
- **Why it is secure now:** a secret pasted into a conversation is masked before it reaches disk, so it is not stored in cleartext under the app data folder (CWE-312/CWE-532; SC-28). The redactor cannot be made super-linear by a hostile transcript (no backtracking + span cap, CWE-1333/400). Counts are integers only (safe to log, CWE-532). Matching is anchored and conservative so ordinary prose is not corrupted (CWE-20 invariant preservation; the title length cap keeps a redacted chat loadable).
- **Accepted / open risk:** (1) **best-effort, known shapes only** — a generic high-entropy secret with no known prefix or assignment context is intentionally not masked (masking it would over-redact ordinary text); this is defence-in-depth, not a guarantee, and does not make a transcript safe to publish. (2) It redacts at the storage boundary only; transcripts written before this change are not scrubbed until re-saved, and the live model request/response is unaffected. (3) It is not encryption; OS permissions on the data folder still matter. New token formats need a scanner + test added.
- **Verification:** `cargo test secret_redactor` (13 passed) + `cargo test chats::` (5 passed, incl. `save_redacts_secrets_from_messages_and_title`, which asserts a pasted GitHub/OpenAI secret is masked in the returned chat and in the copy re-read from disk). `cargo fmt --check` + `cargo clippy --all-targets -- -D warnings` clean. HistoryTest run `2026-12-20_134411Z_secret-redactor_b5bea4f`. No new dependency.
## 2026-12-20 — Tamper-evident activity audit hash chain (roadmap D02)
- **Type:** hardening (audit integrity; closes a MISSING roadmap/audit control)
- **CVE / CWE / advisory:** CWE-345 (insufficient verification of data authenticity), CWE-117 (log injection), CWE-532/CWE-200 (sensitive info in logs), CWE-400 (resource exhaustion), CWE-20 (input validation); NIST SP 800-53 AU-2/AU-9/AU-10, SC-13; FIPS 180-4. No CVE (first-party design gap, not a dependency flaw). No invented IDs.
- **Severity:** no CVSS assigned (first-party, pre-release). Audit item #4 was rated as the top MISSING integrity control for the IDE activity trail.
- **Affected:** `core/src/audit_chain.rs` (new); the audit sink previously in `app/src-tauri/src/main.rs` (`eprintln!` only — not persisted, not tamper-evident).
- **What changed:** added an append-only, SHA-256 hash-chained JSON-lines activity log. `record_hash` covers a length-prefixed, domain-separated (`"nexus-p2p-ide-activity-audit-v1"`) pre-image of `seq`/`time`/`event`/`kind`/`prev`. `verify_records`/`verify_file` re-derive the chain and return the count of records forming an unbroken prefix from genesis (first break stops verification). `AuditChain::open` verifies any existing file **in full** and returns `AuditError::BrokenChain` if it does not fully verify — refusing to append onto tampered history (previously there was no persisted store at all). Labels are rejected if empty, >64 bytes, or containing an ASCII control byte/NUL; file reads are bounded (1 MiB/line, 1e6 records). `time` is caller-supplied (deterministic, single clock read). Only labels/sequence/time/hashes are persisted.
- **Why it is secure now:** editing, deleting, reordering or truncating past events breaks the chain and is detected and located (AU-9/AU-10); an attacker cannot hide a break by appending fresh self-consistent records because `open` fails closed on any non-fully-verifying file (CWE-345); log injection and field-boundary ambiguity are defeated by control-byte rejection and length-prefixing (CWE-117); fields and file size are bounded (CWE-400); FIPS 180-4 SHA-256 via `sha2` (SC-13).
- **Accepted / open risk:** (1) the chain gives integrity + ordering, not confidentiality, and is **not a signature** — a writer who controls the whole file *and* any externally anchored `tip()` can rewrite the entire chain; signing/anchoring the tip (Ed25519, already a `core` dep) is a noted follow-up for non-repudiation against the file owner. (2) `append` assumes a single writer (the shell owns one sink); it is not inter-process concurrency-safe. (3) Routing the Tauri `audit()` sink through `AuditChain` is a follow-up (the shell cannot build in the headless container); the library behaviour is what is verified here.
- **Verification:** `cargo test audit_chain` in `core/` — 10 passed, 0 failed (verification, field tamper, tamper+rehash link-break, reorder, middle-delete, invalid labels, file round-trip+reopen, `open` refusal on head- and tail-tampered files). HistoryTest run `2026-12-20_133125Z_audit-chain_3fa4324` (linked in the CHANGELOG entry). `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` clean. No new dependency, so no new CVE surface; `cargo audit` on `core/` recommended as the standing SCA gate.

## 2026-12-19 — Collaborative-room security audit fixes (published password hash, STUN bind, endpoint SSRF, DoS bounds)
- **Type:** patch + hardening + accepted risk
- **CVE / CWE / advisory:** CWE-916 (fast hash), CWE-759 (no salt), CWE-200 (secret in a published listing), CWE-918 (SSRF), CWE-400 (resource exhaustion), CWE-269/CWE-285 (privilege escalation, documented open risk); NIST SP 800-63B, AC-6
- **Severity:** no CVSS assigned (first-party code, pre-release, not yet wired into the shipped app); the published-hash and SSRF items are the material ones. KEV: n/a. No live CVE lookup performed — these are code-logic flaws, not dependency CVEs.
- **Affected:** core/src/stun_collab.rs, core/src/collab_session_engine.rs, core/src/universal_matrix.rs (test caller), app/src-tauri/src/uacl_jarvis.rs (doc)
- **What changed:**
  - `CollabRoomAdvert` (published in open room listings) no longer carries `password_sha256`. That field was an unsalted single SHA-256 of the room password, published to anyone who could read the listing — fast offline brute force. The advert now carries only `password_required: bool`; `verify_join` routes by the public invite code and returns whether a host-side password check is still outstanding. The password is verified host-side against the salted hash in `CollabRoom` (`collab_session_engine`).
  - `probe_stun_binding_udp` now binds `0.0.0.0:0` instead of `127.0.0.1:0`, so a reflexive probe can actually egress to a public STUN server (the old bind confined it to loopback; only a self-test could pass). Read timeout still bounds the wait (CWE-400).
  - `register_shared_endpoint` replaced its two-string substring deny list with full host-based SSRF validation: http/https only, no userinfo, no IPv6 literal; rejects localhost/.local/.internal, private/loopback/link-local/metadata/broadcast IPv4 literals, numeric IPv4 tricks (e.g. `2130706433`), and hostnames that resolve to any non-public address. IP classification reuses the vetted `discovery::private_ip`.
  - Per-room `patches`, `chat` and `shared_endpoints` collections are now bounded (`MAX_ROOM_ITEMS = 1024`, ring-buffer drop-oldest) so a room member cannot exhaust host memory.
- **Why it is secure now:** no password verifier is published (SP 800-63B — password material stays host-side with a salted hash; the KDF upgrade to Argon2id/scrypt remains a follow-up, noted in code); SSRF is enforced by positive host classification, not a deny list (CWE-918); bounded buffers (CWE-400).
- **Accepted / open risk:** (1) the host-side `CollabRoom` hash is a salted SHA-256, not a password KDF — lower risk because it is never persisted or published; upgrade tracked in code (`collab_session_engine` header). (2) `register_shared_endpoint` validates at registration time only; a hostname can re-resolve to a private address later (DNS rebinding) — the dialing client must re-validate at connect time (`TODO(security)` in code). (3) `uacl_jarvis` grant commands can be called by the untrusted webview with no native confirmation (CWE-269/285); impact is nil today because nothing enforces a UACL grant, but enforcement must not be wired until the privilege-raising commands sit behind a native OS dialog — documented in that file and here.
- **Verification:** `cargo test --lib` in core/ — 247 passed, 0 failed, 2 ignored (includes the rewritten `stun_collab` advert/STUN tests and the hardened `collab_session_engine` SSRF test, which now asserts loopback, private, numeric-IP, userinfo and localhost endpoints are all refused and a public IP literal is accepted). HistoryTest run folder linked in the CHANGELOG entry.

## 2026-12-12 — Tauri commands for the opt-in orchestrator, routing and Codex sandbox pages are allow-listed and loopback-only (PRC-F-23, F-24, F-25)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-78, CWE-22, CWE-918, CWE-20, CWE-522, CWE-209, CWE-79, CWE-117)
- **Severity:** n/a (new opt-in code, off by default; no new dependency, no live CVE lookup needed)
- **Affected:** app/src-tauri/src/devorch.rs, run.rs, main.rs; app/src/components/{DevOrchView,RoutingPagesView,CodexboxPanel}.tsx; app/src/lib/{devorch,routingPages}.ts
- **What changed:** the webview can send only settings values, a peer id, a host name, a routing setup and a test prompt. The peer action is a two-word allow-list mapped to fixed paths; the setup is re-parsed through the core's closed type (64 KiB, unknown fields refused); all calls go through the core's loopback client, whose admin key never reaches the webview or logs; no shell, no URL from the webview; setup command lines are display-only; the sidecar stops at exit; `codex-local` re-checks switch and pin on every run.
- **Why it is secure now:** deny by default and least privilege (NIST CM-7, AC-3, AC-6), input validation (SI-10), fixed error words (SI-11), audit lines with fixed words (AU-3).
- **Verification:** `cargo check --locked` and `cargo test` in app/src-tauri, `cargo test` in core, `npm test`, `tsc --noEmit`; see the run folders linked in the CHANGELOG entry.
- **Accepted risk:** the UI checks mirror the core's rules and can drift; the core is the authority. Windows sidecar launch is not built.

## 2026-12-12 — Opt-in sandbox and orchestrator cores are pinned, fail closed and parameterised (PRC-F-23, F-24, F-25)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-494, CWE-426, CWE-74, CWE-94, CWE-78, CWE-20, CWE-918, CWE-117, CWE-400)
- **Severity:** n/a (new opt-in code, off by default; no live CVE lookup, no new dependency)
- **Affected:** core/src/codexbox.rs, core/src/dev_orch.rs, core/src/routing_pages.rs, core/src/localbox.rs (visibility only)
- **What changed:** a Seatbelt profile that is constant text with `-D` path parameters (deny default, job-folder writes only, no network); helper and gateway programs run only when pinned by absolute path and SHA-256 and re-hashed at each start; the Dev-Orchestrator sidecar gets a cleared environment, loopback addresses, the gateway's lock-down settings and a per-launch 256-bit admin key; routing setups are validated with the gateway's own allow-lists (decision model must be loopback).
- **Why it is secure now:** no path can add sandbox rules; a swapped program is refused; the hub cannot be made public from the IDE; a hostile gateway answer is parsed into capped, cleaned records (NIST AC-3, AC-6, SC-7, SC-39, SI-10, CM-14).
- **Verification:** `cargo test` in core (hostile paths, hash change, writable file, link, loopback URL bypass strings, hostile board data); live macOS and helper runs are open (PC/HW). [core run](../HistoryTest/runs/2026-12-12_144507Z_core_82ce609/RUN.md) 235 passed.
- **Accepted risk:** `sandbox-exec` is deprecated by Apple; the hash check and the exec are not atomic; the admin key sits in the child's environment (same-user readable).

## 2026-12-08 — Distribution profiles are validated and only offered through the import preview (I9)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-20, CWE-400, CWE-601, CWE-79, CWE-522, CWE-602)
- **Severity:** n/a (new feature; the public build's profile is empty)
- **Affected:** core/src/profile.rs, core/examples/check_profile.rs, app/src-tauri/src/settings_io.rs (`profile_get`), app/src/components/SettingsMove.tsx, app/src-tauri/profile/profile.json
- **What changed:** a build-time profile is parsed with a strict schema and allow-listed links; its settings preset is re-checked by `settings_io::parse` and applied only by the person's Apply, gateways without keys; links render as text and are never opened.
- **Why it is secure now:** untrusted-shaped input is held to the same checks as a typed-in gateway (NIST SI-10, AC-3); https-only links with no query or user info (CWE-601, NIST SC-8).
- **Verification:** [core](../HistoryTest/runs/2026-12-08_111311Z_core_6e09e26/RUN.md) 220 passed incl. hostile-link tests; [UI smoke](../HistoryTest/runs/2026-12-08_111325Z_ui-smoke_6e09e26/RUN.md) 168 passed; [Tauri check](../HistoryTest/runs/2026-12-08_111325Z_tauri-check_6e09e26/RUN.md).

## 2026-12-08 — Served engine label is allow-listed text (HX-12)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-79, CWE-200 addressed)
- **Severity:** none; display-only
- **Affected:** core/src/client.rs, core/src/agent.rs, app/src/components/ChatView.tsx, vscode-extension/src/gateway/client.ts, vscode-extension/src/chatView.ts
- **What changed:** `served_model_engine` is read only from the last stream chunk and kept only when it is `ollama`, `nexus-proxy` or `nexus-native`; anything else (a node name, markup) is dropped; shown as text.
- **Why it is secure now:** no node identity can reach the screen through this field (CWE-200), and the value cannot become markup (CWE-79).
- **Verification:** core 209 passed, UI smoke 166 passed, extension 64 passed: [HistoryTest/runs/2026-12-08_110459Z_core_7c5657f](../HistoryTest/runs/2026-12-08_110459Z_core_7c5657f/RUN.md)

## 2026-12-08 — Agent use of NEXUS tools: read-only only, approved per call, no grant fields (HX-17)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-285, CWE-400, CWE-639 addressed; OWASP LLM06 excessive agency)
- **Severity:** none; new opt-in capability with deny-by-default controls
- **Affected:** core/src/mcp_tools.rs, core/src/agent.rs, app/src-tauri/src/agent.rs, app/src/components/ChatView.tsx, app/src/ipc.ts
- **What changed:** an opt-in extra-tools seam lets the agent call the proxy's read-only MCP-NX tools. Write and destructive tools are never offered; the IDE's own tool names can't be shadowed; each call needs the person's Allow (random id, timeout = decline); the execute request carries only tool_name, args and a fixed session id; args, answers and model text are capped.
- **Why it is secure now:** least agency (OWASP LLM06, NIST AC-6) with human approval per call (NIST AC-3); NEXUS keeps enforcing its own registry, trusted levels and guardrail on the server side.
- **Verification:** core 207 passed, real nexus-proxy list 3/3 + execute (virtual tool ran, gateway tool refused, destructive not offered), UI smoke 164 passed: [HistoryTest/runs/2026-12-08_094042Z_mcp-nx-real_7309812](../HistoryTest/runs/2026-12-08_094042Z_mcp-nx-real_7309812/RUN.md)

## 2026-12-08 — MCP-NX tool list is read-only, loopback-only and allow-listed (HX-17)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-74, CWE-79, CWE-117, CWE-400, CWE-522, CWE-918 addressed)
- **Severity:** none; new read-only view
- **Affected:** core/src/mcp_tools.rs, app/src-tauri/src/net.rs, app/src/components/McpToolsPanel.tsx
- **What changed:** new GET-only reader of NEXUS Proxy `/v1/nexus/mcp/tools`; loopback URL checked before I/O; class filter from three constants; 2 MiB / 500 tools / 16 params caps; names allow-listed, text cleaned, full schemas dropped; no token sent; the panel has no run control.
- **Why it is secure now:** the IDE cannot execute or be redirected by the listing (OWASP LLM06, NIST AC-6, SC-7) and tool-author text cannot become markup or unbounded state.
- **Verification:** core 201 passed, real nexus-proxy 3/3 (shown/off/needs token), UI smoke 161 passed: [HistoryTest/runs/2026-12-08_093330Z_mcp-nx-real_5a1c336](../HistoryTest/runs/2026-12-08_093330Z_mcp-nx-real_5a1c336/RUN.md)

## 2026-12-08 — Licence receipts on tools turns and in the extension stay bounded and text-only (I8b)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-79, CWE-113, CWE-400 addressed)
- **Severity:** none; display-only change
- **Affected:** core/src/agent.rs, app/src/components/ChatView.tsx, app/src/ipc.ts, vscode-extension/src/gateway/{client,licence}.ts, vscode-extension/src/agent/tools.ts, vscode-extension/src/chatView.ts, vscode-extension/media/chat.js
- **What changed:** receipts from each tools step are kept distinct and capped at 8 per turn; the extension reads the two receipt headers through the same allow-list as the core (a repeated header is ignored) and shows the label with `textContent`.
- **Why it is secure now:** gateway header text never becomes markup (CWE-79) or unbounded state (CWE-400); invalid values are dropped (CWE-20, CWE-113). Display only: the gateway enforces licences (NIST AC-3).
- **Verification:** core 195 passed, UI smoke 159 passed, extension 63 passed, extension view smoke pass with a markup-bearing label: [HistoryTest/runs/2026-12-08_092614Z_vscode-extension_f9e9394](../HistoryTest/runs/2026-12-08_092614Z_vscode-extension_f9e9394/RUN.md), [HistoryTest/runs/2026-12-08_092615Z_vscode-extension-view_f9e9394](../HistoryTest/runs/2026-12-08_092615Z_vscode-extension-view_f9e9394/RUN.md)

## 2026-12-08 — HX-18 dependency audit refresh; picomatch exception removed
- **Type:** hardening
- **CVE / CWE / advisory:** GHSA-fc5q-39xc-vjpf (withdrawn upstream 2026-11-18); RustSec warnings RUSTSEC-2026-0543, RUSTSEC-2024-0370, RUSTSEC-2026-0370/0371/0372, RUSTSEC-2024-0429 (unmaintained/unsound, no vulnerabilities)
- **Severity:** no vulnerability found; the six RustSec items are warnings in Tauri's Linux GTK/D-Bus stack with no fixed upgrade (glib needs a Tauri major upgrade)
- **Affected:** app/npm-audit-exceptions.json, docs/commands/npm-audit-gate.md
- **What changed:** the only npm audit exception was removed because OSV and GitHub mark the advisory withdrawn and npm audit no longer reports it. The gate now runs with no exceptions at all.
- **Why it is secure now:** every high or critical advisory, dev tooling included, fails the gate again with no carve-out (NIST RA-5, SI-2; SSDF RV.2).
- **Verification:** cargo audit (core: clean; Tauri: 0 vulnerabilities, 6 allowed warnings), npm audit gate passed for app and vscode-extension: [HistoryTest/runs/2026-12-08_092043Z_security-audit_0c6ad12](../HistoryTest/runs/2026-12-08_092043Z_security-audit_0c6ad12/RUN.md)

## 2026-12-08 — NEXUS fit request stays on this computer (HX-13)
- **Type:** hardening (new local request + untrusted answer)
- **CVE / CWE / advisory:** none; CWE-918, CWE-74, CWE-400, CWE-190, CWE-79
- **Severity:** not scored; KEV no
- **Affected:** `core/src/context.rs` (`parse_fit`), `core/src/client.rs` (`nexus_fit`), `app/src-tauri/src/net.rs` (`chat_fit`), `app/src/components/ContextRing.tsx`
- **What changed:** the IDE asks `GET /v1/nexus/fit` only when the active gateway URL is an exact loopback NEXUS URL; the model name is checked and percent-encoded; answer capped at 64 KiB; verdict allow-listed to three words; numbers bounded; display only.
- **Why it is secure now:** no request to remote gateways (SC-7); untrusted text never rendered.
- **Verification:** core 194 passed, UI smoke 158, real nexus-runtime 3/3; HistoryTest `2026-12-08_085143Z_context-ring_5b7ef6d`, `2026-12-08_085201Z_ui-smoke_5b7ef6d`, `2026-12-08_085647Z_nexus-fit_cacc3a1`.

## 2026-12-08 — Project licence view is read-only and allow-listed (HX-9 / I8b)
- **Type:** hardening (new untrusted gateway answer)
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-79, CWE-74, CWE-639
- **Severity:** not scored; KEV no
- **Affected:** `core/src/licence.rs` (`project_view`, `fetch_project`, `licence_unresolved`), `core/src/gwapi.rs` (`answer_error`), `app/src-tauri/src/missions.rs` (`project_licence`), `app/src/components/ProjectLicencePanel.tsx`, `vscode-extension/src/gateway/licence.ts`
- **What changed:** the IDE shows the linked project's accepted licence set; GET only, id pattern-checked, tokens and SPDX allow-listed, lists capped; 503 `licence_unresolved` maps to a fixed sentence (fail closed, like the gateway).
- **Why it is secure now:** display only (AC-6); the gateway enforces authorization (404 for other keys, verified live) and is read-only (405, verified live).
- **Verification:** core 191 passed, extension 60, UI smoke 157, real gateway 4/4; HistoryTest runs `*_cb21eb9`. The script keeps every key in the environment, never argv.

## 2026-12-08 — Settings share codes: end-to-end encryption; 64-bit online-guess risk accepted (HX-16)
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-311, CWE-327, CWE-329, CWE-345, CWE-640, CWE-532, CWE-400, CWE-20
- **Severity:** not scored; KEV no
- **Affected:** `core/src/settings_share.rs`, `core/src/client.rs` (`share_put/get/delete`), `app/src-tauri/src/settings_io.rs`, `app/src/components/SettingsMove.tsx`, `core/Cargo.toml` (`ring` 0.17.14 direct)
- **What changed:** settings shared by code are sealed with AES-256-GCM under an HKDF-SHA256 key from a random 64-bit code; the gateway gets a one-way lookup id, ciphertext and the SHA-256 of a 128-bit revoke token. Defaults: one use, one day (max 30 days, 10 uses).
- **Why it is secure now:** NIST SC-8/SC-28 (gateway cannot read settings), SP 800-38D/RFC 5869 via `ring`. Accepted risk: a 64-bit code could be guessed by trying lookup ids online against the gateway; bounded by one use, short expiry and the gateway's per-IP limits (same decision as NEXUS).
- **Verification:** core lib 189 passed; real gateway relay 4/4; Python cross-check 3/3; UI smoke 156; cargo audit clean (6 allowed warnings in Tauri); HistoryTest runs `*_3a0229b`.

## 2026-12-08 — IDE settings file carries no secrets; import validates like manual entry (HX-16)
- **Type:** hardening (new untrusted input file)
- **CVE / CWE / advisory:** none; CWE-312, CWE-522, CWE-20, CWE-918, CWE-295, CWE-113, CWE-602, CWE-494, CWE-400, CWE-22
- **Severity:** not scored; KEV no
- **Affected:** `core/src/settings_io.rs`, `app/src-tauri/src/settings_io.rs`, `app/src/components/SettingsMove.tsx`
- **What changed:** export has no field for keys, accounts or ids; import re-runs the gateway/routing checks, refuses unknown fields, previews, adds only new URLs without keys, never installs extensions. Accepted risk: a hand-edited file can name any https gateway; the preview shows it before Apply.
- **Why it is secure now:** secrets cannot be written by construction; untrusted entries pass the same allow-lists as typed ones (ASVS V5).
- **Verification:** core lib 184 passed (hostile bundles test), UI smoke 154 passed, cargo audit core clean; HistoryTest `2026-12-08_075529Z_settings-io_92179f9`, `2026-12-08_075545Z_ui-smoke_92179f9`.

## 2026-12-08 — Explain this folder fences folder data and never sends on its own (HX-19)
- **Type:** hardening (new feature handling untrusted folder text)
- **CVE / CWE / advisory:** none; OWASP LLM01/LLM06, CWE-117, CWE-200, CWE-400, CWE-59
- **Severity:** not scored; KEV no
- **Affected:** `core/src/folder_explain.rs`, `app/src-tauri/src/main.rs` (`folder_explain`), `app/src/components/ChatView.tsx`
- **What changed:** README text and names are fenced as data (fence markers in the README neutralised), secret-like names counted not named, walk capped; the result only fills the chat draft.
- **Why it is secure now:** the person reviews every byte before it is sent; injected instructions are framed as data.
- **Verification:** core lib 182 passed (hostile README test), UI smoke 152 passed (no send on click); HistoryTest `2026-12-08_075125Z_folder-explain_f510371`, `2026-12-08_075141Z_ui-smoke_f510371`.

## 2026-12-08 — Chat context ring reads /api/show with an allow-list (HX-13)
- **Type:** hardening (new untrusted input)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-1284, CWE-400, CWE-79
- **Severity:** not scored; KEV no
- **Affected:** `core/src/context.rs`, `core/src/client.rs` (`context_window`), `app/src-tauri/src/net.rs`, `app/src/components/ContextRing.tsx`
- **What changed:** the window number from the gateway is read only from `num_ctx` or `<arch>.context_length`, range 1..16 Mi, body capped at 512 KiB; the value is display-only. Accepted risk: a contributor node can report a wrong window (informational only).
- **Why it is secure now:** untrusted numbers cannot change what is sent or drop messages; parsing is bounded.
- **Verification:** core lib 179 passed, UI smoke 151 passed; HistoryTest `2026-12-08_074725Z_context-ring_3c76ad8`, `2026-12-08_074741Z_ui-smoke_3c76ad8`.

## 2026-12-08 — NEXUS node status panel is read-only by construction (HX-14, HX-15)
- **Type:** hardening (new feature reading local runtime state)
- **CVE / CWE / advisory:** none; controls for CWE-918, CWE-601, CWE-200, CWE-400, CWE-117, CWE-79, CWE-522
- **Severity:** not scored; KEV no
- **Affected:** `core/src/nexus_node.rs`, `core/src/nexus.rs` (`probe_agent` now crate-visible), `app/src-tauri/src/net.rs`, `app/src/components/NexusNodePanel.tsx`
- **What changed:** the IDE reads `/v1/nexus/swarm/status` and `/v1/nexus/network/training` from the loopback NEXUS Runtime with GET only, keeps allow-listed fields (no public address or peer data), caps bodies at 64 KiB and lists at 32 models, and never sends a management token.
- **Why it is secure now:** the IDE cannot switch sharing on (NIST AC-6); requests cannot leave the computer (SC-7); output is text-only.
- **Verification:** core lib 175 passed (fake runtime asserts only GET is sent), UI smoke 150 passed; HistoryTest `2026-12-08_074321Z_nexus-node_81a0456`, `2026-12-08_074332Z_ui-smoke_81a0456`.

## 2026-12-07 — Project memory copy: redaction and integrity checks
- **Type:** hardening (new published content)
- **CVE / CWE / advisory:** none; controls for CWE-200, CWE-359, CWE-20, CWE-22, CWE-59, CWE-400
- **Severity:** n/a
- **Affected:** `docs/project-memory/`, `scripts/sync_project_memory.py`, `scripts/test_sync_project_memory.py`
- **What changed:** project memory and settings are now copied into the repo. Public copy: machine and display names (hashed deny list), Windows paths and drive letters, internal thread/session ids, e-mail addresses, UUID-shaped references and hosting deployment ids are replaced by placeholders. Inputs are allow-listed and size-capped, symlinks refused, writes kept inside the destination.
- **Why it is secure now:** `check` recomputes SHA-256 of every file and fails on any text still matching a redaction rule (NIST SI-7, AC-22); gitleaks runs on the folder before commit. Accepted risk: deny-list words are stored as SHA-256 and can be guessed by dictionary.
- **Verification:** `python3 -I scripts/test_sync_project_memory.py` (7 passed), `sync_project_memory.py check` ok, `gitleaks detect --no-git --source docs/project-memory` no leaks (HistoryTest run linked in the changelog).

## 2026-12-05 — Mission tool lane and public-sandbox confirmation (I8c), long-run view (I8d)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-862, CWE-20, CWE-117, CWE-400, CWE-59
- **Severity:** not scored; KEV no
- **Affected:** `core/src/long_run.rs`, `app/src-tauri/src/{missions,net,main}.rs`, `app/src/components/{MissionsView,LongRunPanel}.tsx`, `app/src/ipc.ts`, `vscode-extension/src/{missionsView.ts,missions/longRun.ts}`
- **What changed:** an Autopilot mission starts only where the project copy lists an available `exec` tool; on a gateway picked from the public list it needs the person's confirmation for that mission (never stored). Gateway text in the new plan view is stripped of control, bidi and zero-width characters and capped; events must have growing sequence numbers; the per-mission cursor file is capped, re-validated and written atomically with mode 0600.
- **Why it is secure now:** no project copy or check command goes to a stranger's sandbox node without an explicit, per-mission decision (NIST AC-3, OWASP ASVS V4.1.3); shown text cannot reorder or hide content (CWE-117).
- **Accepted risk:** a gateway that does not answer the tools listing keeps the old start behaviour (no lane check), so older gateways keep working; the public-sandbox confirmation still applies.
- **Verification:** `HistoryTest/runs/2026-12-05_151811Z_core_7b6b144` (core 157 pass / 0 fail / 4 ignored), `HistoryTest/runs/2026-12-05_151835Z_webview_7b6b144` (app 8 pass, build, Tauri check), `HistoryTest/runs/2026-12-05_151846Z_vscode-ext_7b6b144` (extension 58 pass, build)

## 2026-12-05 — Strict routing headers to P2P-AI gateways (I8a) and HistoryTest record restore (AUD-IDE-03)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-113, CWE-20, CWE-400, CWE-209, CWE-117, CWE-354
- **Severity:** not scored; KEV no
- **Affected:** `core/src/routing.rs`, `core/src/client.rs`, `app/src-tauri/src/net.rs`, `app/src/components/RoutingPanel.tsx`, `vscode-extension/src/gateway/{routing,client}.ts`, `vscode-extension/src/gateways.ts`; `.gitattributes`, 16 runs in `HistoryTest/runs/`
- **What changed:** new opt-in request headers are built only from allow-listed values with the gateway's grammar
  and caps, re-checked on load and before every send; gateway 400 bodies are matched against a fixed table and never
  shown. Separately, 16 archived runs got back the exact bytes their manifests hash, stored with `-text`.
- **Why it is secure now:** no header injection or oversized input path (NIST SI-10, CWE-113); errors expose no
  untrusted text (CWE-209); the test record verifies again without rewriting any manifest (NIST AU-9, AU-10).
- **Verification:** `HistoryTest/runs/2026-12-05_150048Z_core_0efd22b`, `..._150108Z_webview_0efd22b`,
  `..._150115Z_vscode-ext_0efd22b`; `python3 scripts/history_test.py verify` fails only on the 4 runs marked INVALID on 2026-11-23.

## 2026-12-05 — DOMPurify 3.5.1 (security audit)
- **Type:** CVE remediation (advisory)
- **CVE / CWE / advisory:** GHSA-hrxw-jjj6-2g2j; CWE-79
- **Severity:** npm audit: high (CVSS not re-scored here); EPSS and KEV not checked in this run
- **Affected:** `app/package.json` (`dompurify` dependency and `overrides`), `app/package-lock.json`, comment in `app/vite.config.ts`; versions 3.4.18 -> 3.5.1
- **What changed:** the sanitizer used for all Markdown and HTML the editor services render is raised to 3.5.1, the current release; the override keeps every Monaco package on the same copy.
- **Why it is secure now:** the known DOMPurify bypass fixed in 3.5.0 is no longer in the bundle (OWASP A03, ASVS V5.3, NIST SI-2).
- **Verification:** `npm ls dompurify` = 3.5.1, `npm test` 8 pass, `npm run build` ok, `npm audit --omit=dev` 0 (`HistoryTest/runs/2026-12-05_143946Z_security-audit_69b1cb7`); full scan `HistoryTest/runs/2026-12-05_144008Z_security-scan_69b1cb7`; report [security-audit-2026-12-05.md](security-audit-2026-12-05.md).

## 2026-12-01 — Strict `role`, `open_slots` and `offers.sandbox_os` advert fields (P2P-AI ADR-039 M0)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `core/src/discovery.rs` (`verify_advert`, `ad_role`), `core/tests/discovery.rs`, vectors copy
- **What changed:** the three new optional fields are accepted only in their exact shapes: closed value sets, integer
  slot counts within caps (floats refused), swarm places never above their Nexus pool, `open_slots` only with role
  `dev-orchestrator`, which must not offer federation or client access. Any other shape still refuses the record.
- **Why it is secure now:** schema validation at the trust boundary (NIST SI-10, CWE-20), bounded values (CWE-400),
  fields inside the Ed25519-signed body (CWE-345); a private hub cannot appear in the public gateway list (NIST AC-6).
- **Verification:** `cargo test --test discovery` in `core/` 5/5 with the refreshed vectors (19 new refused cases),
  clippy clean; HistoryTest run linked in the PR.

## 2026-12-01 — curve25519-dalek 4.1.3 → 5.1.0 (RUSTSEC-2026-0620)
- **Type:** CVE remediation (RustSec advisory)
- **CVE / CWE / advisory:** RUSTSEC-2026-0620 ("Scalar Multiplication Arithmetic Bug in AVX-512 Backend"), category crypto-failure; no CVE id shown
- **Severity:** no CVSS in the advisory; not in KEV (no CVE id). Reachability here is low: 4.1.3 uses the AVX-512 backend only when built with a nightly compiler on an AVX-512 CPU, and this project builds on stable; the worst case the advisory gives for `ed25519-dalek` is a valid signature under an attacker-chosen key reading as invalid
- **Affected:** `core/Cargo.toml` (`ed25519-dalek`), `core/Cargo.lock`, `app/src-tauri/Cargo.lock`
- **What changed:** `ed25519-dalek` 2.2.0 → 3.0.0, which requires `curve25519-dalek` 5.x; the lockfiles now hold 5.1.0 (the advisory's fixed version). No code change was needed
- **Why it is secure now:** the patched version is used (NIST SI-2, SSDF RV.2), so `cargo audit` reports no vulnerability in either lockfile
- **Verification:** `cargo audit --file core/Cargo.lock` (0 vulnerabilities) and `--file app/src-tauri/Cargo.lock` (0 vulnerabilities, 6 allowed unmaintained/unsound warnings unchanged from before); core 144 tests pass; runs `HistoryTest/runs/2026-12-01_063334Z_core_d1c9e43` and `2026-12-01_063354Z_security-scan_d1c9e43`, both pass

## 2026-12-01 — Accept the signed `offers` and `tls_pin_sha256` advert fields
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-20 (strict shape checks kept), CWE-347
- **Severity:** no CVSS; interop/availability: gateways using the P2P-AI ADR-037 fields were refused and hidden
- **Affected:** `core/src/discovery.rs` (`verify_advert`, `Advert`, `PublicGateway`), `app/src/ipc.ts`, `app/src/components/PublicGateways.tsx`
- **What changed:** the field allow-list gains `offers` and `tls_pin_sha256`; `offers` must be exactly `{"sandbox": bool}`, the pin exactly 64 lowercase hex; both are inside the Ed25519-signed body; the list shows "Runs tools" as plain text
- **Why it is secure now:** fields stay allow-listed and shape-checked before the signature check and are covered by the signature, so a directory cannot add or change them (NIST SI-10, CWE-20, CWE-347); the UI renders them as text only (CWE-79)
- **Verification:** `cargo test --test discovery` did not compile against the old verifier with the new assertions and passes after; the whole core suite, clippy `-D warnings`, `tsc --noEmit` and `npm test`; runs `HistoryTest/runs/2026-12-01_053219Z_core_0bd17f0` and `2026-12-01_053231Z_webview_0bd17f0`, both pass

## 2026-11-23 — cookie 0.18.2 → 0.18.3 (RUSTSEC-2026-0594)
- **Type:** CVE remediation (RustSec advisory)
- **CVE / CWE / advisory:** RUSTSEC-2026-0594 ("Private cookie nonces can repeat in processes that fork"), published 2026-11-23; CWE-323 (nonce reuse). No CVE id was shown by `cargo audit`.
- **Severity:** no CVSS score was shown by `cargo audit`; not checked against KEV (no CVE id).
- **Affected:** `app/src-tauri/Cargo.lock` (cookie 0.18.2, a transitive dependency of tauri 2.12.6). The IDE does not fork and does not use private cookies, so exposure was low.
- **What changed:** `cargo update -p cookie --precise 0.18.3`. Only the lockfile changes.
- **Why it is secure now:** the patched version from the advisory's solution (`>=0.18.3`) is used (NIST SI-2, SSDF RV.2).
- **Verification:** `cargo audit --file app/src-tauri/Cargo.lock` and `cargo audit --file core/Cargo.lock` report no vulnerabilities (unmaintained-crate warnings only, unchanged). `cargo check` of the shell passes. HistoryTest run `2026-11-23_150116Z_supply-chain_f6a0000` (exit 0).

## 2026-11-23 — Tool calls written as reply text are read under the same checks
- **Type:** hardening (behaviour change with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-77, CWE-400, OWASP LLM01
- **Severity:** n/a (no vulnerability; a model's text could already only become a pending proposal)
- **Affected:** `core/src/agent.rs` (`text_tool_calls`, `run_turn`); also `app/src-tauri/src/missions.rs` (`no_projects` probe, fixed path, error kind only, CWE-209)
- **What changed:** when a step has no real tool calls, a reply that is entirely a JSON tool call (optionally in `<tool_call>` tags or one code fence) is treated as the call.
- **Why it is secure now:** the reply must be nothing but the call (no prose around it), at most 64 KiB and 8 calls, and each name must be a tool offered this turn (run tools only when Runs is on); arguments must be an object. The call then takes the normal path: strict argument checks, read tools on the folder allow-list, edits as pending changes the person accepts, runs only after per-run approval. So a file that makes the model echo JSON gains nothing it could not already get with a real tool call (OWASP LLM01, NIST AC-6).
- **Verification:** core unit tests `calls_written_as_text_are_read_only_when_they_are_the_whole_reply` and `a_turn_takes_a_call_written_as_text`; PC run to be archived in HistoryTest.

## 2026-11-23 — HistoryTest binary artifacts excluded from line-ending conversion
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-354 (improper validation of integrity check value) as the failure mode prevented
- **Severity:** n/a (record integrity, no product code)
- **Affected:** `.gitattributes`, `HistoryTest/INDEX.csv`
- **What changed:** `HistoryTest/**/*.{png,jpg,jpeg,gif,webp,pdf,zip,gz}` are `binary`, so git never converts line endings inside them. The index was regenerated from the run folders.
- **Why it is secure now:** archived evidence keeps the exact bytes its manifest hashes, so the SHA-256 chain stays verifiable (NIST AU-9, AU-10).
- **Verification:** `git ls-files --eol HistoryTest`: all 34 images `-text`; the PNG's SHA-256 matches its manifest; `history_test.py verify`: 171 runs, the only problem is the chain note on `2026-11-23_035621Z`, which was already marked invalid.

## 2026-11-23 — NEXUS Engine support: keyless loopback boundary and studio settings discovery
- **Type:** hardening (new local engine integration)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-59, CWE-79, CWE-209, CWE-287, CWE-400, CWE-522, CWE-601, CWE-918, NIST SP 800-53 SC-7 / IA-5
- **Severity:** n/a (new feature)
- **Affected:** `core/src/nexus.rs` (new), `core/src/gateways.rs`, `core/src/client.rs`, `core/src/gwapi.rs`, `app/src-tauri/src/{net,main}.rs`, `app/src/{ipc,components/{NexusConnect,NetworkView,ChatView,MissionsView}}.tsx`, `vscode-extension/src/{nexus,gateways,extension,chatView,missionsView}.ts`, `vscode-extension/src/gateway/{checks,client}.ts`
- **What changed:** added discovery and health verification for local NEXUS Proxy (`127.0.0.1:11435`) and NEXUS Runtime (`127.0.0.1:11436`) without API keys.
- **Why it is secure now:**
  - `Kind::Nexus` / `kind: "nexus"` enforces canonical `http://127.0.0.1:<port>` (`1024..=65535`, no path/query/userinfo) on save, on `GatewayStore::open` / `GatewayStore.list()`, and in `Client::new` / `GatewayClient` before any HTTP request (`NIST SC-7`, `CWE-918`).
  - `key = None` is permitted **only** when `kind == Kind::Nexus` on a verified `127.0.0.1` loopback URL (`Authorization` header omitted); all remote, manual, `Local`, and `TandemForge` gateways continue to fail closed (`NetError::NoKey`) without credentials (`CWE-287`).
  - Reading `~/.nexus-studio/studio-settings.json` is capped at 64 KiB and refuses symlinks (`store::read_capped` / `fs.lstatSync`, `CWE-59`, `CWE-400`); HTTP probes use 2 s timeouts, 64 KiB body caps, `max_redirects(0)`, and no env proxy (`CWE-601`); account links (`gateway_set_account`) are refused on `Kind::Nexus` so remote bearer tokens can never be sent to local engines (`CWE-522`).
  - Telemetry strings (`simd`, model modes) are ASCII-sanitized and rendered strictly as React / DOM text (`CWE-79`); errors use fixed strings with no raw paths or URLs (`CWE-209`).
- **Verification:** HistoryTest runs `2026-11-23_114345Z_core_dc07c54` (core), `2026-11-23_114348Z_live-nexus_dc07c54` (live NEXUS proxy + runtime E2E), `2026-11-23_114353Z_shell_dc07c54` (Tauri shell), `2026-11-23_114250Z_ui_dc07c54` (UI smoke 133/133), `2026-11-23_114356Z_vscode-ext-unit_dc07c54` (extension 48/48), `2026-11-23_114426Z_security-scan_dc07c54`, and `2026-11-23_114428Z_vscode-ext-audit_dc07c54`.

## 2026-11-23 — Agent commits: applying a gateway patch to the person's repository
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-59, CWE-73, CWE-77, CWE-88, CWE-367, CWE-460, CWE-829
- **Severity:** n/a (new code)
- **Affected:** `core/src/scm.rs` (`check_patch`, `apply_checkpoint`, `run_with`), `core/src/projects.rs` (`checkpoint_view`), `app/src-tauri/src/agent_commits.rs`, `app/src/components/AgentCommits.tsx`
- **What changed:** a patch from the gateway is applied only after the person's click, only after `check_patch` passes (plain edits of allow-listed paths; no renames, modes, links, binaries; exact hunk counts; no `.git`, `..`, absolute, `\` or `:` paths), and with nothing of the person's staged. Patch and message reach git on standard input. Hooks and repository programs stay off. A failed commit is undone. The outcome is reported once.
- **Why it is secure now:** the gateway cannot make the IDE write outside the folder or run anything (CWE-22, CWE-88; OWASP LLM06); the person decides each commit (NIST AC-3).
- **Verification:** core tests `checkpoint_patches_are_checked_and_cut_to_the_diff` (15 hostile patches) and `real_git_applies_an_agent_checkpoint` (real git: staged refusal, not-fitting patch changes nothing, hooks do not run, message kept); runs in HistoryTest.
## 2026-11-23 — VS Code extension: sign in with a P2P-AI account (A3)
- **Type:** hardening (new component, authentication)
- **CVE / CWE / advisory:** none. CWE-20, CWE-208, CWE-338, CWE-346, CWE-352, CWE-400, CWE-522, CWE-532, CWE-601, CWE-918
- **Severity:** none (new feature, used only when a gateway is linked to an account). KEV: no.
- **Affected:** `vscode-extension/src/accounts.ts` (new), `vscode-extension/src/{gateways,extension,chatView,missionsView}.ts`, `vscode-extension/src/gateway/client.ts`, `.gitattributes` (new)
- **What changed:** the extension gets the same controls as the IDE: sign-in only in the system browser (`openExternal`), PKCE S256 and `state` from `crypto.randomBytes`, `state` compared with `timingSafeEqual`, `iss` checked, repeated parameters refused, a 127.0.0.1 listener on a random port for one callback with a 5-minute limit and Cancel. Home calls use a fresh agent with no proxy from the environment, no redirects, a 64 KiB answer cap and timeouts. Refresh tokens are kept only in VS Code SecretStorage and stored again before use after each rotation, under one lock; account tokens stay in memory, must be visible ASCII of at most 4096 characters before they go into a header, and never reach webviews, settings or logs. Output channel audit lines use fixed words. `.gitattributes` keeps HistoryTest files LF so their SHA-256 chain holds on Windows.
- **Why it is secure now:** RFC 8252 and RFC 7636 (OWASP ASVS V51), protected authenticators (NIST IA-5, CWE-522), header injection blocked (CWE-20), SSRF limits on home calls (CWE-918), audit of authentication events (NIST AU-2), record integrity (NIST AU-10).
- **Verification:** on the Windows PC: `npm ci` (0 vulnerabilities), HistoryTest `2026-11-23_035759Z_vscode-ext-check_9243fa4` (tsc 0 errors) and `2026-11-23_035800Z_vscode-ext-unit_9243fa4` (44 of 44).

## 2026-11-23 — Accounts (ADR-030 A3): native sign-in and account tokens for gateways
- **Type:** hardening (new component, authentication); accepted risk
- **CVE / CWE / advisory:** none. CWE-20, CWE-78, CWE-79, CWE-200, CWE-208, CWE-294, CWE-346, CWE-352, CWE-400, CWE-522, CWE-532, CWE-601, CWE-613, CWE-918
- **Severity:** none (new feature, used only when a gateway is linked to an account). KEV: no.
- **Affected:** `core/src/accounts.rs` (new), `core/src/gateways.rs` (`account` link), `app/src-tauri/src/{account,net,main}.rs`, `app/src/components/{AccountsPanel,NetworkView}.tsx`, `app/src/ipc.ts`
- **What changed:** sign-in runs in the system browser, never an embedded view, so the app never sees the password (RFC 8252 8.12). PKCE S256 with a 32-byte CSPRNG verifier; a 32-byte `state` compared in constant time; the `iss` answer checked against the home (RFC 9207 mix-up defence); repeated or missing parameters refused; the loopback listener is bound to 127.0.0.1 on a random port, takes one callback, caps connections and gives up after 5 minutes or on Cancel. Account service addresses must be https (plain http only for 127.0.0.1, shown as INSECURE — DEV ONLY), have no user, query or fragment, and only allow-listed path characters. Refresh tokens are kept only in the OS keychain under their own service and are stored again before use after each rotation; a reused or revoked token clears the session. Access tokens stay in memory, are scoped to one gateway id (`resource`), and are never sent to the webview, the Node extension host, logs or errors. Sign-out revokes at the home. An operator-made one-time password must be replaced before any gateway token. The browser is started without a shell, and only for the checked home's `/authorize?` link. Audit lines use fixed words only.
- **Why it is secure now:** OAuth for native apps per RFC 8252 and RFC 7636 (OWASP ASVS V51), protected authenticators (NIST IA-5, CWE-522), short-lived scoped tokens (NIST IA-2, AC-6), session ending on revocation (CWE-613), injection-free browser launch (CWE-78), audit of authentication events (NIST AU-2, AU-3).
- **Accepted risk:** a gateway does not yet publish which account service it trusts or its account id, so the person types both; a wrong id only gets "not accepted" from the gateway. Refresh tokens live as long as the account service's session policy allows.
- **Verification:** HistoryTest `2026-11-23_031826Z_core_ffb62c3` (134 passed), `2026-11-23_031839Z_ui_ffb62c3` (126 of 126), `2026-11-23_031903Z_live-accounts_ffb62c3` (19 of 19, including a token for another gateway id refused), `2026-11-23_032814Z_security-scan_ffb62c3` (cargo audit: 0 vulnerabilities, 6 pre-existing allowed warnings in the Tauri Linux stack; npm audit: 0).

## 2026-11-22 — Phase I6d: Electron compatibility host
- **Type:** hardening (new component, supply chain); accepted risk
- **CVE / CWE / advisory:** none. CWE-22, CWE-59, CWE-79, CWE-94, CWE-250, CWE-276, CWE-362, CWE-409, CWE-494, CWE-522, CWE-601, CWE-732, CWE-918
- **Severity:** none (new feature, off by default). KEV: no.
- **Affected:** `core/src/electron_host.rs` (new), `core/src/node_host.rs` (`Launcher.env`, `safe_parts` shared), `core/examples/node_host_serve.rs`, `app/src-tauri/src/{nodehost,main}.rs`, `app/src/components/NodeHostPanel.tsx`, `app/src/ipc.ts`
- **What changed:** an opt-in switch runs the Node extension host's pinned server with Electron 43.8.3 in Node mode. Electron comes from Electron's own GitHub release, pinned per OS and CPU by SHA-256 (taken from our download, equal to the release's `SHASUMS256.txt`), and is downloaded only after the person agrees. The unzip allow-lists paths, refuses links, caps entries and bytes, and never unpacks the set-uid `chrome-sandbox`. Files are owner-only. The only addition to the scrubbed environment is the fixed `ELECTRON_RUN_AS_NODE=1`. Switch changes are audited. The native-module scan only reads, with caps and without following links.
- **Why it is secure now:** integrity of the new binary (NIST SI-7, SA-12, SSDF PS.2), least function by default (NIST CM-7), safe archive handling (CWE-22, CWE-59, CWE-409), no privilege-raising helper (CWE-250).
- **Accepted risk:** Electron 43.8.3 is the version VS Code 1.145.2 ships. A live advisory lookup was not done from the cloud; re-check it on every editor library upgrade. Only its Node runtime is used. Native modules run with the person's rights, as Node extensions already do, and only in a trusted folder.
- **Verification:** HistoryTest `2026-11-22_121508Z_electron-pin_01bc30e`, `2026-11-22_121508Z_core_01bc30e` (116 passed), `2026-11-22_121522Z_ui_01bc30e` (118 of 118), `2026-11-22_121549Z_node-host-electron_01bc30e` and `2026-11-22_121624Z_node-host-electron_01bc30e` (real server: activates under Electron, expected failure on plain Node), `2026-11-22_121745Z_security-scan_882c782` (cargo audit, npm audit gate, licence gate: pass).

## 2026-11-22 — Side track X3: missions in the VS Code extension; settings file
- **Type:** hardening (new component); patch (settings race)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-59, CWE-74, CWE-79, CWE-150, CWE-178, CWE-200, CWE-276, CWE-312, CWE-345, CWE-362, CWE-367, CWE-400, CWE-918; OWASP LLM06
- **Severity:** settings race: low (a setting could come back or vanish, for example a removed gateway reappearing; no key was ever involved, keys are in SecretStorage). KEV: no.
- **Affected:** `vscode-extension/src/missions/projects.ts`, `src/missionsView.ts`, `src/fileState.ts` (new), `src/gateways.ts`, `src/chatView.ts`, `src/extension.ts`, `src/viewMessages.ts`, `src/gateway/{checks,client}.ts`, `src/agent/{tools,workspace}.ts`, `media/missions.js`, `package.json`; `core/src/projects_vectors.rs` (tests only)
- **What changed:** missions run only on a trusted local folder. Push applies the agent deny list and the gateway's path grammar, re-hashes each file before upload and commits with `base_version`. Pull checks each download against the listed SHA-256, takes only UTF-8 text and only makes pending changes the person accepts per file. Ids are checked before they go into a URL. Every gateway field is cleaned and drawn as text. An approval carries the digest of the arguments the extension fetched, not one from the webview. Audit lines use fixed words only. Settings moved from `globalState` to `state.json` (atomic `wx` temp file and rename, mode 0600, folder 0700, read capped at 1 MiB, values re-checked on read).
- **Why it is secure now:** human approval bound to what was shown (OWASP LLM06, CWE-345), integrity of transfers (NIST SI-7), least data to the gateway (CWE-200), input validation at the boundary (NIST SI-10), and settings that can't be undone by another process's stale copy (CWE-362).
- **Verification:** HistoryTest `2026-11-22_114442Z_core_ae1f4aa`, `2026-11-22_115617Z_vscode-ext-unit_0c3ceb5` (35 of 35), `2026-11-22_115617Z_vscode-ext-integration_0c3ceb5` (1.147.0, stable over 10 repeats; 20 earlier repeats with 0 failures), `2026-11-22_115715Z_vscode-ext-integration_0c3ceb5` (1.95.0), `2026-11-22_114505Z_vscode-ext-ui_ae1f4aa`, `2026-11-22_115718Z_vscode-ext-audit_0c3ceb5` (npm audit: 0). The failing run `2026-11-22_114456Z_vscode-ext-integration_ae1f4aa` is kept with a note.

## 2026-11-22 — Side track X2: agent tools in the VS Code extension
- **Type:** hardening (new component); accepted risk
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-59, CWE-73, CWE-79, CWE-200, CWE-367, CWE-400, CWE-538, CWE-770; OWASP LLM01, LLM06
- **Severity:** none (new feature). KEV: no.
- **Affected:** `vscode-extension/src/agent/{workspace,tools}.ts`, `src/review.ts`, `src/chatView.ts`, `src/extension.ts`, `src/viewMessages.ts`, `src/gateway/{checks,client}.ts`, `media/chat.js`, `package.json`; `core/src/agent_vectors.rs` (tests only)
- **What changed:** the extension's chat can give the model the IDE's five folder tools. They are read-only on disk: edits and new files only become pending changes. A change is written only when the person accepts it, through an atomic write with a SHA-256 version check, so a file changed meanwhile is refused and a new file never replaces one that appeared. The tools run only in a trusted workspace on a local folder. The same deny list as the IDE keeps likely secrets out of reads, listings and search. Paths pass the IDE's allow-list, and links are never followed. Tool arguments are strict JSON, and every budget from the IDE applies. The diff is VS Code's read-only text diff of in-memory documents, and the view can only name a pending change.
- **Why it is secure now:** human approval for every write (OWASP LLM06, NIST AC-6), least data to the gateway (CWE-200), confinement (CWE-22, CWE-59), and lost-update protection (CWE-367). The shared cases make the IDE and the extension apply the same rules (NIST SI-10).
- **Accepted risk:** Node has no handle-based file access, so the link check and the open are two steps (TOCTOU, CWE-367). Only a program already running as the person could use the gap, and it can change the files directly. TODO(security) in `workspace.ts`.
- **Verification:** HistoryTest `2026-11-22_113321Z_core_67b1744` (core 104 + 7 passed), `2026-11-22_113334Z_vscode-ext-unit_67b1744` (25 of 25, including links refused, conflicts and budgets), `2026-11-22_113346Z_vscode-ext-integration_67b1744` and `2026-11-22_113352Z_vscode-ext-integration_67b1744` (real VS Code 1.147.0 and 1.95.0: `.env` refused and never sent, nothing written before Accept, a hand edit not overwritten), `2026-11-22_113405Z_vscode-ext-audit_67b1744` (npm audit: 0).

## 2026-11-22 — Side track X1: VS Code extension; IPv6 gateway URL check
- **Type:** hardening (new component); patch (URL check)
- **CVE / CWE / advisory:** none. CWE-20, CWE-79, CWE-113, CWE-209, CWE-295, CWE-319, CWE-400, CWE-522, CWE-601, CWE-668; GHSA-g3hv-75wg-m249 (minimatch, dev tool only, overridden)
- **Severity:** URL check: low (only loopback IPv6 addresses could be affected, and the extra text was dropped, not used). KEV: no.
- **Affected:** `vscode-extension/` (new), `core/src/gateways.rs` (`split_host_port`)
- **What changed:** the extension keeps keys only in VS Code's SecretStorage and sends them only as `Authorization` to a strictly checked https address (plain http only to loopback, marked INSECURE — DEV ONLY). It never follows redirects, supports an optional pinned CA, and uses a webview with `default-src 'none'`, nonce scripts and text-only rendering. Every answer and webview message has size caps, errors are fixed messages, and nothing is exported to other extensions. Its test hooks exist only in VS Code's test mode. The Rust URL check now refuses text after an IPv6 `]`.
- **Why it is secure now:** the same allow-list checks hold in both clients, enforced by the shared test cases (NIST SI-10, SC-8, SC-13; ASVS V5, V6.4, V9).
- **Accepted risk:** VS Code may send extension requests through its configured proxy and add OS certificates to the trust list, so a pinned CA may not be the only root inside VS Code (TODO(security) in `client.ts`). `minimatch` is overridden to 11.0.9 in the dev-only packager `@vscode/vsce` 4.1.1, which asks for ^10.2.6. Packaging works with it.
- **Verification:** HistoryTest `2026-11-22_112152Z_core_a704618` (core 99 + 5 passed, with the shared cases), `2026-11-22_112214Z_vscode-ext-unit_a704618` (extension 14 of 14), `2026-11-22_112214Z_vscode-ext-integration_a704618` (real VS Code 1.147.0: pass), `2026-11-22_112220Z_vscode-ext-integration_a704618` (real VS Code 1.95.0: pass), `2026-11-22_112222Z_vscode-ext-audit_a704618` (npm audit: 0), `2026-11-22_112223Z_vscode-ext-package_a704618` (.vsix built).

## 2026-11-22 — url 2.5.9 (RUSTSEC-2026-0592)
- **Type:** CVE remediation (dependency patch)
- **CVE / CWE / advisory:** RUSTSEC-2026-0592, stack overflow in `Url::origin()` on nested `blob:` URLs (CWE-674, uncontrolled recursion). No CVE ID was listed in the advisory output we saw.
- **Severity:** denial of service (crash) at most. No CVSS score was shown in `cargo audit`. KEV: no.
- **Affected:** `app/src-tauri/Cargo.lock` (`url` 2.5.8, pulled in by Tauri and HTTP crates); `core/Cargo.lock` was not affected.
- **What changed:** `cargo update -p url --precise 2.5.9`, which also updated `form_urlencoded` 1.2.2 to 1.2.3.
- **Why it is secure now:** the patched version from the advisory is in the lockfile (NIST SI-2, flaw remediation).
- **Verification:** `cargo audit` in `app/src-tauri`: exit 0 with only the unmaintained and unsound warnings that are already allowed. `cargo check` passes. Found by PC local CI (`local-ci/supply-chain`) on PR 23. HistoryTest 2026-11-22_101242Z_security-scan_9ebb059.

## 2026-11-22 — Phase I6c-4: Node host pins moved to our own build
- **Type:** hardening (supply chain)
- **CVE / CWE / advisory:** none. CWE-494; NIST SI-7, SA-12
- **Severity:** none. KEV no.
- **Affected:** `core/src/node_host.rs` (`PINS`, `SERVER_BUILD`, `SERVER_COMMIT`, `VSCODE_VERSION`), `core/tests/node_host_real.rs`
- **What changed:** the pins are our Linux x64 and Windows x64 builds of VS Code 1.145.2's server, on the IDE repo's pre-release `node-host-1.145.2` (github.com, already an allowed host). The VSCodium 1.140 pins were removed. macOS and Linux arm64 have no pin, so they get nothing (fail closed). On Windows the build script adds the Windows SDK's tools folder (a fixed admin-only path, CWE-427) to the end of `PATH` for `signtool.exe`, which VS Code uses only to check and strip signatures. The repo was made public on Pheonix's choice; before that, its full history was scanned for secret patterns (tokens, keys, private keys) and only test fixtures matched. Commit author emails become public, which Pheonix accepted.
- **Why it is secure now:** the app accepts only the exact published bytes. The pin was taken by downloading the file back anonymously from the release and hashing it, and it equals the build record's hash (NIST SI-7, CWE-494).
- **Accepted risk:** the publisher's GitHub account can replace a release file, but the app would refuse it because of the pinned hash. gitleaks itself was not run (not installed in the cloud); the regex scan is weaker.
- **Verification:** HistoryTest 2026-11-22_061544Z_node-host-pin_dab272f (published file downloaded anonymously, SHA-256 equals the pin, pass), 2026-11-22_061550Z_core_dab272f (core tests 95 + 5 + 2 passed), 2026-11-22_061612Z_ui_dab272f (UI smoke 114/114). The real download test (`node_host_real`, ignored by default) can't run in the cloud because the app uses no proxy and the cloud has no direct internet; it runs on the PC once the Windows pin is in.

## 2026-11-22 — Phase I6c-4: Node extension host server built from pinned VS Code source
- **Type:** hardening (supply chain)
- **CVE / CWE / advisory:** none. CWE-494, CWE-20, CWE-78; NIST SA-12, CM-7, SI-7; SSDF PS.2, PW.4; SLSA build L1
- **Severity:** none (new build tooling). KEV no.
- **Affected:** `scripts/build_node_host.py`, `core/examples/node_host_serve.rs`, `app/src/monaco.ts`, `app/tests/ui-smoke.mjs`
- **What changed:** the server for Node extensions can be built from VS Code's MIT source at an exact tag and commit (checked twice: the clone and the built `product.json`), with Node checked against the tag's `.nvmrc` and dependencies from the lockfile (`npm ci`). The GitHub Copilot extension and runtime and the marketplace debugger extensions are removed from the server (least functionality, NIST CM-7: no third-party AI client in the IDE's server). Only two files in the clone are changed, and the build stops on any other change. The archive gets a SHA-256 and a build record for pinning.
- **Why it is secure now:** the bytes the app will pin come from a known source commit, not from a third party's binary release; the app keeps refusing any other bytes (NIST SI-7).
- **Accepted risk:** builds aren't bit-for-bit reproducible across machines yet (VS Code's bundler); the pin is of the published file. The cloud build filled `@vscode/ripgrep`'s cache by hand from the same github.com release file because the cloud proxy blocks `api.github.com` (that package checks no hash itself, upstream behaviour).
- **Dependency:** VS Code 1.145.2 (MIT), commit c4453f8ea430795f941c1b2ff6c9321135a74a02; Node 24.22.1 (SHA-256 checked against nodejs.org SHASUMS256.txt). A live advisory lookup for VS Code 1.145.2 was not done from the cloud; none known to us on 2026-11-22.
- **Verification:** HistoryTest runs 2026-11-22_053759Z_node-host-build_4096b2e (build, pass) and 2026-11-22_053720Z_ui-node-host-real_832a0a7 (real editor with this server, 116/116).

## 2026-11-22 — Phase I6c-3: no console windows, local folders only, Node host version check
- **Type:** hardening; patch
- **CVE / CWE / advisory:** none. CWE-1188 (unsafe default), CWE-20, CWE-436 (interpretation conflict between editor and server); NIST SI-10, CM-7
- **Severity:** none known to be exploitable (found in testing on the PC). KEV no.
- **Affected:** `core/src/{node_host,container}.rs`, `app/src-tauri/src/nodehost.rs`, `app/src/{nodeHost,ipc}.ts`, `app/src/lib/vscodeVersion.ts`, `app/src/components/NodeHostPanel.tsx`
- **What changed:** console programs started by the windowed app (the Node host's `node.exe`, container engine calls) use `CREATE_NO_WINDOW`, so no stray console window can be typed into or closed by mistake. The folder path sent to the editor drops the `\\?\` prefix and network shares are refused before anything is downloaded or started. The editor checks that the Node host is built from its own VS Code minor version before offering or connecting it; a value that doesn't parse never matches (fail closed).
- **Why it is secure now:** a mismatched server no longer gets a half-working connection whose messages reach the wrong handlers (CWE-436); the check is a deny-by-default allow-list on a strict version format (CWE-20, CWE-1188, NIST SI-10). Node code still runs only in a trusted local folder (NIST AC-3).
- **Verification:** HistoryTest runs 2026-11-22_042952Z_node-host_c727219 (PC, partial: version check verified in the real app, no Node extension ran), 2026-11-22_042549Z_core_c727219 (95 passed), 2026-11-22_042600Z_app-unit_c727219 (8 passed), 2026-11-22_042600Z_ui_c727219 (114/114).

## 2026-11-22 — Phase I6c-3: real VSCodium server pinned by SHA-256
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-494, CWE-306; NIST SI-7, SA-12; SSDF PS.2
- **Severity:** none (pins for an existing control). KEV no.
- **Affected:** `core/src/node_host.rs` (`VSCODIUM`, `VSCODIUM_COMMIT`, `PINS`), `core/tests/node_host_real.rs`
- **What changed:** the pin list, empty until now (so nothing could download), holds VSCodium 1.140.06880's server for five OS and CPU pairs. Each hash was computed on the PC from the downloaded file and matched the `.sha256` VSCodium publishes; a file with any other hash is refused. Other platforms still get nothing.
- **Why it is secure now:** only those exact bytes are ever unpacked and run (NIST SI-7, CWE-494). The real server was checked to refuse requests without its connection token (CWE-306) and to close its port when stopped.
- **Dependency:** VSCodium server 1.140.06880 (MIT, built from VS Code 1.140). A live advisory lookup for it was not possible from the cloud; no advisory known to us on 2026-11-22.
- **Verification:** HistoryTest runs 2026-11-22_015908Z_node-host_506f165 (PC, real server, pass) and 2026-11-22_015916Z_core_506f165 (94 passed).

## 2026-11-22 — Phase I6c-2: Node extensions in the editor, local host connection, CSP for 127.0.0.1
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none (new feature). CWE-59, CWE-200, CWE-306, CWE-522, CWE-598, CWE-610, CWE-829, CWE-918; NIST AC-3, SC-7
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/{extensions,node_host}.rs`, `app/src-tauri/src/{nodehost,ext}.rs`, `app/src-tauri/tauri.conf.json`, `app/vite.config.ts`, `app/src/{nodeHost,monaco,main,ipc}.ts(x)`, `app/src/components/{NodeHostPanel,ExtensionsView,Editor}.tsx`
- **What changed:** Node extensions install and run only in the local host of a trusted folder; the host gets a fresh copy of the enabled Node extensions on every start (no links). The page may connect to `ws://`/`http://127.0.0.1:*` for the host; the build strips every local source from VS Code's extension host iframe CSP and fails if one is left. The editor sends the token only to the host on 127.0.0.1, over the socket, kept in memory (not the URL or web storage). Extensions can't make the window open other server folders. The full folder path reaches the webview only once the folder is trusted.
- **Why it is secure now:** Node code runs only after the person's trust click (CWE-829, NIST AC-3); web extensions still reach nothing on this computer (CWE-918, NIST SC-7; tested with a counting local server); the host is reachable only with its token (CWE-306).
- **Accepted risk:** while the host runs, the editor and web extensions can read files through it (`vscode-remote://`), including outside the folder; only in a trusted folder, where Node extensions already can. Documented in docs/features/node-extensions-design.md.
- **Dependency:** `@codingame/monaco-vscode-remote-agent-service-override` 39.0.5 (MIT); npm audit gate passed 2026-11-22.
- **Verification:** HistoryTest runs 2026-11-22_014615Z_core_10da8d4 (94 passed), 2026-11-22_014626Z_ui_10da8d4 (113/113), 2026-11-22_014647Z_app-unit_10da8d4, 2026-11-22_014648Z_security-scan_10da8d4.

## 2026-11-21 — Phase I6c-1: Node extension host core (download check, safe unpack, folder trust, local sidecar)
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none (new feature). CWE-22, CWE-59, CWE-214, CWE-306, CWE-330, CWE-409, CWE-494, CWE-522, CWE-532, CWE-601, CWE-829, CWE-918; NIST SI-7, AC-3, AC-6, AU-2; SSDF PS.2
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/{node_host,lib}.rs`, `core/Cargo.toml`, `app/src-tauri/src/{nodehost,main}.rs`, both `Cargo.lock` files, `THIRD-PARTY-NOTICES.txt`
- **What changed:** the core can download the VSCodium server only from a per-OS pin with its SHA-256 (the pin list is empty, so it fails closed until the real files are pinned), from GitHub release hosts only, public addresses only, every redirect checked. The `.tar.gz` is unpacked entry by entry into a fresh folder (no `..`, absolute or drive paths, no links, hard links or devices, size and count caps, owner-only permissions) and renamed into place. The server starts only for a folder in the trust list, on 127.0.0.1 with a 192-bit token passed in a 0600 file, with an environment rebuilt from an allow-list so gateway keys and tokens never reach extensions. One server at most; it stops on folder change, trust removal and app exit.
- **Why it is secure now:** a tampered download is never used (NIST SI-7, CWE-494); a hostile archive can't write outside its folder (CWE-22, CWE-59, CWE-409); an untrusted folder never runs Node code (CWE-829); other local programs can't drive the server without the token (CWE-306).
- **Dependency:** `tar` 0.4.46 and `filetime` 0.2.30 added; RustSec scan of both lockfiles found no vulnerabilities (2026-11-21).
- **Accepted risk:** Node extensions run with the person's own rights, as in VS Code; mitigated by folder trust and installs from Open VSX by the person's action only.
- **Verification:** HistoryTest runs 2026-11-21_232857Z_core_3e0d986 (93 passed), 2026-11-21_232914Z_security-scan_3e0d986 (failed: stale notices), 2026-11-21_232948Z_security-scan_f363048 (pass).

## 2026-11-21 — Phase I6b: internet for web extensions through the core, asked per extension
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none (new feature). CWE-113, CWE-345, CWE-400, CWE-532, CWE-565, CWE-601, CWE-862, CWE-918; NIST AC-3, SC-7, SC-8, AU-2
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/{ext_net,extensions,lib}.rs`, `app/src-tauri/src/{ext,main}.rs`, `app/src/{extNetShim,extHostWorker,extNet,extensions,monaco,ipc,App}.ts(x)`, `app/src/components/{ExtNetConsent,ExtensionsView}.tsx`
- **What changed:** web extensions may reach public https sites only after the person allows it once per extension (consent card naming the site; Extensions view shows, allows and stops it). Their `fetch` calls go over a private BroadcastChannel to the page and are made by the Rust core, which accepts public https hosts only (checked in the URL and again at connect time), checks every redirect (at most 3), allow-lists methods and headers, drops `Cookie`/`Host`/proxy/hop-by-hop headers, never returns `Set-Cookie`, caps sizes and time, runs at most 8 at once and logs only the extension id and host. The worker's CSP is unchanged.
- **Why it is secure now:** internet is deny by default, granted only by the person's click and checked again by the core on every request (NIST AC-3, CWE-862); an allowed extension still can't reach this computer, the local network, the gateway, TandemForge or cloud metadata (CWE-918, NIST SC-7).
- **Accepted risk:** all web extensions share one worker, so a hostile extension could borrow the access of one the person allowed (by having it make the call, or by forging stack traces through `Error.prepareStackTrace`, which VS Code lets extensions set). The docs say to install only trusted extensions while any has internet. An allowed extension can send what it sees in the editor to the sites it reaches.
- **Verification:** HistoryTest runs 2026-11-21_231802Z_core_caf40d4 (87 passed), 2026-11-21_231813Z_ui_caf40d4 (105/105, including a forged channel and a no-extension-frame call), 2026-11-21_231829Z_app-unit_caf40d4, 2026-11-21_231829Z_security-scan_caf40d4 (no vulnerabilities).

## 2026-11-21 — Phase I6b hardening and accepted risk: web extensions in a sandboxed worker
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none (new feature). CWE-94, CWE-95, CWE-201, CWE-693, CWE-918, CWE-1021; NIST SC-7, AC-4, CM-7; ASVS V14.4
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/extensions.rs`, `app/src-tauri/src/ext.rs`, `app/src/{extensions,monaco}.ts`, `app/src/components/ExtensionsView.tsx`, `app/src-tauri/tauri.conf.json`, `app/vite.config.ts`
- **What changed:** web extensions (a `browser` entry) install after the same hash and signature checks and run only in VS Code's web worker extension host: a Worker created by a hidden iframe (`sandbox="allow-scripts allow-same-origin"`) of the app's own origin. Node-only extensions and extensions asking for proposed APIs are refused. The app CSP gained `'unsafe-eval'` (VS Code loads web extension code with `new Function`), the iframe script's SHA-256 hash, `frame-src 'self'` and `frame-ancestors 'self'` (was `'none'`). The IDE page gets a second, stricter meta CSP without `'unsafe-eval'`, built from the same string. Turning off or removing a web extension restarts the host without it.
- **Why it is secure now:** the worker is bound by both the app CSP and the iframe's own CSP, so it can fetch only `'self'` and `data:`; it has no DOM and no Tauri bridge; `vscode.env.openExternal` is refused. Each was proven from inside a running extension in the UI smoke test (NIST SC-7, AC-4). The page keeps its no-eval policy (CWE-95). Other sites still can't frame the app (CWE-1021).
- **Accepted risk:** `'unsafe-eval'` in the header CSP (the meta CSP removes it for the page; the iframe and its worker keep it). A web extension can read and change the text of files open in the editor, like any editor extension, and can fetch the app's own bundled files. The iframe hash pins monaco-vscode-api 39.0.5. The real desktop webviews (WebView2, WebKitGTK) are not yet checked; that is on the PC list.
- **Verification:** HistoryTest runs 2026-11-21_215005Z_core_fd65ba7 (83 passed), 2026-11-21_215016Z_ui_fd65ba7 (98/98), 2026-11-21_215028Z_app-unit_fd65ba7, 2026-11-21_215028Z_security-scan_fd65ba7 (no vulnerabilities).

## 2026-11-21 — Phase I7 hardening: pairing with TandemForge on this computer
- **Type:** hardening
- **CVE / CWE / advisory:** none (new feature). CWE-20, CWE-209, CWE-400, CWE-522, CWE-532, CWE-918; NIST SC-7, SC-8, IA-2, AC-4
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/{tandemforge,gateways,client,lib}.rs`, `app/src-tauri/src/{net,main}.rs`, `app/src/ipc.ts`, `app/src/components/{NetworkView,TandemForgeConnect}.tsx`
- **What changed:** the IDE reads only a port from TandemForge's `engine.json` (4 KiB cap, strict JSON, `api` 1, port 1024 to 65535) and talks only to `http://127.0.0.1:<port>`; a saved TandemForge entry with any other URL is refused when the list loads. The pairing code (`tfa_` + 40 to 100 base64url characters) is checked against TandemForge before it is saved, kept only in the OS keychain, and sent only as a bearer header to loopback. The HTTP client's https-only switch is now off only for loopback http URLs the URL check already allowed.
- **Why it is secure now:** the code never leaves the computer or reaches the webview, logs or files (NIST SC-7, IA-5; CWE-522, CWE-532); TandemForge on its side limits the code to its `/v1` engine routes and local models (TandemForge SECURITY-LOG, same date).
- **Verification:** HistoryTest runs 2026-11-21_205545Z_core_1e284ce, 2026-11-21_205557Z_ui_1e284ce (91/91), 2026-11-21_205630Z_tf-engine-e2e_1e284ce (wrong code 401, pairing code refused on `/api`, browser Origin 403, revoke closes access), 2026-11-21_205639Z_security-scan_1e284ce (no vulnerabilities; carried-over warnings only).

## 2026-11-21 — Phase I6a hardening: verified Open VSX extensions, editor services, CSP
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none (new feature). CWE-22, CWE-59, CWE-79, CWE-94, CWE-117, CWE-209, CWE-345, CWE-400, CWE-409, CWE-494, CWE-601, CWE-918; NIST SI-7, AU-2, AU-3, AC-3, CM-7; SSDF PS.2
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/extensions.rs`, `app/src-tauri/src/{ext,main}.rs`, `app/src/{extensions,monaco,main,ipc}.ts`, `app/src/components/ExtensionsView.tsx`, `app/src-tauri/tauri.conf.json`, `app/package.json`, `app/stubs/jschardet`
- **What changed:** extensions install only on the person's click, one at a time, after the `.vsix` matches the SHA-256 Open VSX publishes and its Ed25519 signature verifies with the key Open VSX publishes; unsigned extensions and any with code (`main`/`browser`) are refused. Downloads are https only, public addresses only, no environment proxy, at most one redirect to the two Open VSX hosts, with size caps. The archive is unpacked entry by entry (only `extension/`, allow-listed path parts, no links, 10,000 files / 50 MiB each / 300 MiB total) through cap-std into a staging folder that is renamed into place. The webview gets files only for enabled extensions and only from their own folder. CSP: `'wasm-unsafe-eval'` added to `script-src` (WebAssembly compilation for the TextMate regex engine; JavaScript `eval` stays blocked), `'self' data: blob:` to `connect-src` and `blob:` to `img-src`/`font-src` for files made inside the page; no remote host added. `jschardet` (LGPL-2.1+) replaced by a stand-in.
- **Why it is secure now:** a swapped download, a package under a borrowed name, extension code, zip slip, zip bombs, SSRF and markup from the registry are each refused before anything is written or shown (NIST SI-7, CM-7; OWASP ASVS V5, V12, V14.4).
- **Accepted risk:** Open VSX is trusted to publish the right hash and key; a compromise of open-vsx.org itself would pass the check (the verified-publisher badge and the person's choice remain). `'wasm-unsafe-eval'` lets any script already allowed by `script-src 'self'` compile WebAssembly. `cargo audit` warnings carried over from before (Tauri's Linux GTK stack: glib 0.18 unsound iterator; chrono, proc-macro-error, zbus_names, zvariant unmaintained), no vulnerabilities.
- **Verification:** HistoryTest runs 2026-11-21_173347Z_core_848b60e, 2026-11-21_173357Z_ovsx-cached_848b60e, 2026-11-21_173412Z_ui_848b60e (87/87), 2026-11-21_173418Z_app-unit_848b60e, 2026-11-21_173522Z_security-scan_848b60e.

## 2026-11-17 — picomatch ReDoS in build tooling (GHSA-fc5q-39xc-vjpf), no fixed version yet
- **Type:** accepted risk
- **CVE / CWE / advisory:** CVE-2026-112366, GHSA-fc5q-39xc-vjpf, CWE-1333 (inefficient regular expression)
- **Severity:** CVSS 3.1 7.5 High (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`); CVSS 4.0 `AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`.
  EPSS 0.00335 (27th percentile, FIRST, 2026-11-17). CISA KEV: not listed (checked 2026-11-17).
- **Affected:** `picomatch` up to and including 4.0.7 (every published version; 4.0.7 is the newest on npm as of
  2026-11-17). Reached only through dev dependencies in `app/` (`vite` 6 and `@tailwindcss/vite`, through `tinyglobby` and `fdir`). `npm audit --omit=dev` reports 0 vulnerabilities,
  so nothing shipped in the installers contains it.
- **What changed:** no dependency change: there is no patched release to move to (upstream fix proposed in
  micromatch/picomatch PR 194, not released), and npm's suggested "fix" is a vite downgrade that still pulls
  picomatch. The owner chose a dated exception: CI and the local CI now run `scripts/npm_audit_gate.py`, which fails
  on any high or critical advisory in shipped dependencies, and in dev dependencies unless the exact advisory is
  listed, unexpired, in `app/npm-audit-exceptions.json` (this one expires 2026-12-31).
- **Why the risk is accepted:** the flaw is a CPU-exhaustion (availability) issue when an attacker controls a glob
  pattern such as `+(*)`. In this repository picomatch runs only inside build and lint tools on a developer or CI
  machine, with glob patterns written in our own config files; no user, network peer or model output supplies a
  pattern, and none of it runs in the shipped app (NIST RA-3, RA-5; SSDF RV.2). Worst case is a slow or hung local
  build, which the CI timeout stops.
- **Revisit:** when picomatch publishes a release after 4.0.7, update the lock file (`npm update picomatch` or an
  `overrides` entry) and close this entry. Review again by 2026-12-31 at the latest.
- **Verification:** live checks on 2026-11-17: `npm view picomatch versions` (newest 4.0.7), OSV.dev record
  GHSA-fc5q-39xc-vjpf (`last_affected: 4.0.7`), `npm audit --audit-level=high` (fails on this advisory only) and
  `npm audit --omit=dev --audit-level=high` (0 vulnerabilities). HistoryTest run 2026-11-17_232934Z_security-scan_64acea3.

## 2026-11-17 — Phase I5d hardening: local container runner (Docker or Podman)
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none (new feature). CWE-78, CWE-88, CWE-20, CWE-200, CWE-250, CWE-269, CWE-284, CWE-400, CWE-426, CWE-494, CWE-522, CWE-526, CWE-770; NIST AC-6, SC-7, SI-7, SR-3; CIS Docker 5.3, 5.10, 5.12, 5.25, 5.28
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/{container,localbox,lib}.rs`, `app/src-tauri/src/{run,agent,main}.rs`, `app/src/components/{RunView,ChatView}.tsx`, `app/src/{App.tsx,ipc.ts}`
- **What changed:** runs go into `<engine> run --rm --pull=never --network=none --cap-drop=ALL
  --security-opt=no-new-privileges --read-only` with a small `nosuid,nodev` `/tmp`, process, memory, open-file and
  core limits, a non-root user (own uid on Linux), only the job folder and the cache mounted (`:Z` on SELinux), a
  fixed environment, and a wall-clock kill by container name. Images come from a fixed list pinned by sha256 digest
  and are downloaded or built only by **Get image**; the engine is found in absolute PATH folders only; all engine
  calls are argument lists; the image id from the webview is checked against the list.
- **Why it is secure now:** project code in a container cannot reach the network, the person's files or secrets,
  change the image, gain privileges or outlive its run; a swapped or tampered image tag cannot change what runs
  (NIST AC-6, SC-7, SI-7, SR-3; SLSA).
- **Accepted risk:** a container shares the host kernel; a kernel or engine escape is out of scope (rootless Podman
  recommended). The Rust image's packages are not pinned one by one (`dnf install rust-toolset`); the base is.
  Image contents are Red Hat's and were not scanned here (`trivy image <ref>` recommended).
- **Verification:** HistoryTest runs 2026-11-17_140846Z_windows-containers_8bba2b4 (PC,
  Docker Desktop: 12/12 real container checks incl. the Rust image build, core tests pass),
  2026-11-17_140706Z_local-containers_104f232 (cloud Docker: 11 passed, Rust skipped for lack of network),
  2026-11-17_140653Z_core_104f232 (unit tests incl. the forbidden-flag check), 2026-11-17_140753Z_security-scan_104f232
  (0 vulnerabilities).

## 2026-11-17 — Phase I5c hardening: Windows local sandbox (AppContainer and job object)
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none (new feature). CWE-78, CWE-88, CWE-158, CWE-200, CWE-403, CWE-404, CWE-426, CWE-459, CWE-526, CWE-732, CWE-400; NIST AC-6, SC-7, SC-4, SI-6
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/localbox.rs`, `core/src/localbox_win.rs`, `core/Cargo.toml`
- **What changed:** Windows runs start suspended in an AppContainer with no capabilities and are resumed only inside
  a job object (kill on close, 1024 processes, 8 GiB, CPU = 8 x time limit, all UI restrictions); only the three
  pipe handles are inherited; the environment is built from scratch; only `.exe` programs found by name on PATH
  (no `.bat`/`.cmd`, no Store aliases); command lines quoted by the C runtime rules, NUL refused; folder grants only
  to the sandbox's own `S-1-15-2-` SID through `icacls` (argument list), recorded before they are made and removed
  after the run or at the next run after a crash; the container's folder emptied after each run; the runner is
  offered only when a confined test start works.
- **Why it is secure now:** project code on Windows cannot reach the network, the person's other files, other
  programs' windows or clipboard, or outlive its run (NIST AC-6, SC-7, SC-4; fail closed per SI-6).
- **Accepted risk (toolchain mode, pending Pheonix's choice):** the job may start other programs (including
  `cmd.exe`) and run files it builds in its job folder and cache; during a run the toolchain folders it uses carry
  a read-and-execute entry for the sandbox SID; the Windows and Program Files folders are readable by any app
  container. Documented in features/local-sandbox.md section 6.
- **Verification:** HistoryTest runs 2026-11-17_134640Z_windows-sandbox_dbbc5cd (real Windows confinement test
  passed; cargo, go, unittest inside the sandbox; npm blocked by the Node.js folder's permissions),
  2026-11-17_133400Z and 134223Z (earlier failing runs), 2026-11-17_134717Z_security-scan_dbbc5cd (0 vulnerabilities).

## 2026-11-17 — Phase I5c hardening: local OS sandbox for runs on this computer
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none (new feature). CWE-200, CWE-522, CWE-22, CWE-59, CWE-269, CWE-250, CWE-693, CWE-400, CWE-404, CWE-426, CWE-526, CWE-668, CWE-78; NIST AC-3, AC-6, SC-4, SC-7, SI-6
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/{localbox,testparse,store}.rs`, `app/src-tauri/src/{run,agent,main}.rs`, `app/src/components/{RunView,ChatView}.tsx`
- **What changed:** local runs execute on a fresh owner-only copy of the folder (deny list, no links, caps) inside
  new user, network, PID, mount, IPC, UTS and cgroup namespaces; Landlock allows only system and toolchain folders
  (read and execute) and the job folder and cache (write), and denies TCP; seccomp refuses namespace, mount, ptrace,
  bpf, io_uring, keyring and similar calls, Unix sockets and TIOCSTI, and kills other architectures; no_new_privs,
  rlimits, PID-1 job with parent-death signal, wall-clock kill; cleared environment; program only from PATH folders
  outside the project. Any failed setup step exits 126 before the program starts; the runner is offered only when
  Landlock and user namespaces work.
- **Why it is secure now:** untrusted project code cannot read the person's secrets, change their files, reach the
  network or local services, or outlive the run (NIST AC-6, SC-7, SC-4; fail closed per NIST SI-6).
- **Accepted risk (pending Pheonix's choice):** toolchain mode lets the job execute any program in system and
  toolchain folders, including shells; `/etc` is readable; a kernel bug in namespaces, Landlock or seccomp is out of
  scope. Documented in features/local-sandbox.md section 6.
- **Verification:** HistoryTest runs 2026-11-17_131847Z_core_e980a8c (real-kernel confinement test),
  2026-11-17_131900Z_local-toolchains_e980a8c (6/6), 2026-11-17_131928Z_ui-smoke_e980a8c (77/77),
  2026-11-17_131937Z_security-scan_e980a8c (0 vulnerabilities).

## 2026-11-17 — Phase I5b hardening: running tests and commands, and the assistant asking to run
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-78, CWE-88, CWE-22, CWE-200, CWE-400, CWE-79, CWE-150, CWE-639; OWASP LLM01, LLM06 (none: new feature)
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/{runner,agent,gwapi}.rs`, `app/src-tauri/src/{run,agent,missions,main}.rs`, `app/src/components/{RunView,ChatView}.tsx`
- **What changed:** runs go to the gateway's sandbox tools only (no network, read-only, non-root, on a snapshot);
  requests are an argument list or a framework from a fixed list, with checked folder, word count, size, control
  characters and time limit; the chat's run tools exist only with Runs on and a linked folder, and each request
  waits for the person's Allow on a card, answered by its own random id (Decline on Stop, close or 5 minutes);
  output is cleaned and capped; only the gateway runner is accepted; audit words only.
- **Why it is secure now:** a prompt-injected model cannot run anything without the person seeing the exact request
  and allowing it (OWASP LLM06, NIST AC-3, AC-6); nothing runs through a shell (CWE-78); runs cannot reach the
  network (NIST SC-7).
- **Accepted risk:** the folder (minus the deny list) is sent to the linked gateway, as in phase I4; a person-started
  run needs no second confirmation. Documented in features/run-and-test.md section 6.
- **Verification:** HistoryTest runs 2026-11-17_125930Z_core_618354d, 2026-11-17_125934Z_ui-smoke_618354d (75/75),
  2026-11-17_125953Z_live-gateway_618354d (13/13: no network, time limit, `.env` never stored),
  2026-11-17_125944Z_security-scan_618354d (0 vulnerabilities).

## 2026-11-17 — Installers: licence gate and signed checksums
- **Type:** hardening (supply chain); accepted risk
- **CVE / CWE / advisory:** none. CWE-494, CWE-1357; NIST SI-7, SR-3, AC-6; SLSA build integrity
- **Severity:** none (new release path)
- **Affected:** `app/src-tauri/tauri.conf.json`, `app/src-tauri/THIRD-PARTY-NOTICES.txt`
- **What changed:** installers are built by P2P-AI's `release_app.py` from a clean tagged tree, after a deny-by-default
  licence gate; `SHA256SUMS` is cosign-signed; uploads are drafts. Per-user NSIS install (no admin).
- **Accepted risk (Pheonix, 2026-11-17):** no Authenticode signature yet; Windows shows a SmartScreen warning and users
  check `SHA256SUMS` with the project key.
- **Why it is secure now:** downloads can be verified with the project key (NIST SI-7); licences are gated (SR-3).
- **Verification:** [licence gate](../HistoryTest/runs/2026-11-17_085507Z_installers_1b95d91/RUN.md), [Linux bundle](../HistoryTest/runs/2026-11-17_085509Z_installers_1b95d91/RUN.md).

## 2026-11-17 — Workspace file access through a folder handle (TOCTOU)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-367, CWE-59, CWE-22 (none: no reported vulnerability)
- **Severity:** none scored; it needed another local program racing the IDE. KEV no.
- **Affected:** `core/src/workspace.rs`, `core/Cargo.toml`, `core/Cargo.lock`, `app/src-tauri/Cargo.lock`
- **What changed:** the workspace keeps a cap-std `Dir` handle on the opened folder. Paths still pass the allow-list,
  then are opened beneath that handle, which refuses any path (including through links) that leaves the folder; type
  and size come from the open file. Saves open the parent folder once and write the temp file and rename inside it.
- **Why it is secure now:** no check-then-use on path names remains (CWE-367); confinement is enforced by the open
  itself (NIST AC-3, AC-6). cap-std is a Bytecode Alliance crate used by Wasmtime (NIST SP 800-161: maintained, widely used).
- **Verification:** HistoryTest runs 2026-11-17_125223Z_core_6ebd731 (66 tests incl. the link-swap test), 2026-11-17_125233Z_security-scan_6ebd731 (OSV: 0 advisories), 2026-11-17_125226Z_shell_6ebd731 (shell build
  not possible in the container, marked invalid).

## 2026-11-17 — Phase I5a hardening: running git on repositories someone else made
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-829, CWE-94, CWE-78, CWE-88, CWE-427, CWE-526, CWE-22, CWE-400, CWE-79, CWE-209 (none: new feature)
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/scm.rs`, `core/src/workspace.rs`, `app/src-tauri/src/{scm,main}.rs`, `app/src/components/{SourceControlView,DiffReview}.tsx`
- **What changed:** git runs from an absolute PATH entry outside the folder, with an argument list, a cleared
  environment, `GIT_LITERAL_PATHSPECS=1`, hooks off (`core.hooksPath` to the null device, `--no-verify`),
  `core.fsmonitor=false`, `protocol.allow=never`; repositories whose own config sets filter programs (other than
  git-lfs), signing, includes, `core.worktree` or worktree config are refused; paths from git pass the workspace
  allow-list; time, output and entry caps; fixed messages.
- **Why it is secure now:** opening or committing in an untrusted repository cannot run that repository's programs
  (CISA Secure by Design, NIST CM-7, SI-10); no network or credentials are involved (NIST AC-6).
- **Accepted risk:** the person's global git settings and the git installation are trusted (they are the person's
  own); documented in features/source-control.md section 6.
- **Verification:** HistoryTest runs 2026-11-17_090743Z_core_86e1c4f (real-git test: planted hook did not run,
  literal `*`), 2026-11-17_090746Z_ui-smoke_86e1c4f (64/64), 2026-11-17_090757Z_security-scan_86e1c4f (0 vulnerabilities).

## 2026-11-17 — Phase I4 hardening: project sync and missions with review
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-200, CWE-538, CWE-345, CWE-494, CWE-362, CWE-367, CWE-22, CWE-73, CWE-918, CWE-93, CWE-400, CWE-79, CWE-209, CWE-532; OWASP LLM06 (none: new feature)
- **Severity:** none (new feature built with these controls). KEV no.
- **Affected:** `core/src/{gwapi,projects,agent,workspace,client}.rs`, `app/src-tauri/src/{missions,net,main}.rs`, `app/src/components/{MissionsView,ChatView,StatusBar}.tsx`
- **What changed:** pushing the folder applies the agent deny list, skips symlinks and build folders, re-hashes each
  file just before upload, and commits with `base_version`; pulled files must match the listed SHA-256, must be text,
  never include denied names, and only become pending changes accepted per file; approval decisions carry the
  arguments' SHA-256; gateway paths pass a strict grammar; API calls are limited to `/v1/` on the active gateway;
  multipart names allow-listed with a random boundary; size and count caps everywhere; gateway error text replaced by
  fixed messages; fixed audit words.
- **Why it is secure now:** human approval for every local write (NIST AC-6, OWASP LLM06), integrity of downloaded
  content (NIST SI-7), no lost updates (CWE-362/367), least data sent (NIST SC-8 over TLS, deny list), no
  information leakage in errors or logs (NIST AU-3, CWE-209/532).
- **Accepted risk:** the folder's contents (except denied names) are uploaded to the chosen gateway and copied to a
  node to run the mission; a secret inside an ordinary file is sent. Mitigation: deny list, the skipped-files report,
  choose a trusted gateway, keep secrets out of the code folder (features/missions.md section 6).
- **Verification:** HistoryTest runs 2026-11-17_082336Z_core_7e32c2d (60 tests), 2026-11-17_082340Z_shell_7e32c2d,
  2026-11-17_082340Z_ui-smoke_7e32c2d (57/57), 2026-11-17_082359Z_security-scan_7e32c2d (0 vulnerabilities), 2026-11-17_085225Z_live-gateway_bfae51f (real
  gateway: .env never stored, stale approval digest refused, nothing written before Accept; 19/19).

## 2026-11-17 — Phase I3 hardening: human approval for every agent change
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-200, CWE-538, CWE-22, CWE-367, CWE-20, CWE-400, CWE-79; OWASP LLM01, LLM06 (none: new feature)
- **Severity:** none (new feature built with these controls)
- **Affected:** `core/src/agent.rs`, `core/src/client.rs`, `app/src-tauri/src/agent.rs`, `app/src/components/{ChatView,DiffReview}.tsx`
- **What changed:** the model's tools only read; edits become pending changes written on the person's Accept with the
  version check; likely secrets are hidden from every tool; strict tool arguments; step, call, size and turn budgets;
  tool text shown as text; audit lines without paths.
- **Why it is secure now:** least privilege and human approval for every write (NIST AC-6, OWASP LLM06), prompt
  injection limited to proposals the person reviews (OWASP LLM01), confinement and lost-update checks reused from the
  editor.
- **Accepted risk:** the deny list is by name; secrets inside ordinary files can be read and sent to the chosen
  gateway (documented in features/agent-tools.md section 6, with Tools off as the mitigation).
- **Verification:** HistoryTest runs 2026-11-17_065236Z_core_e919fcd (48 tests), 2026-11-17_065240Z_ui-smoke_e919fcd
  (45/45), 2026-11-17_065249Z_security-scan_e919fcd (0 vulnerabilities).

## 2026-11-17 — App icons built from the official logo
- **Type:** hardening (supply-chain hygiene for binary assets)
- **CVE / CWE / advisory:** none. NIST SSDF PS.3, PW.6.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** `app/src-tauri/icons/*`, `app/src-tauri/tauri.conf.json` (`bundle.icon`).
- **What changed:** the icons are generated from one committed source logo by a script in the P2P-AI repository instead of placeholders; no code, CSP or capability changed.
- **Why it is secure now:** binary assets are reproducible and reviewable (`make_icons.py --check` catches drift), and no new dependency enters this repository.
- **Verification:** `HistoryTest/runs/2026-11-17_062058Z_branding_ea76006` (29 of 29 checks, 11 for the IDE set).
## 2026-11-17 — Phase I2b hardening: signed public gateway list
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-347, CWE-345, CWE-694, CWE-918, CWE-350, CWE-601, CWE-295, CWE-294, CWE-330, CWE-79,
  CWE-400 (none: new feature)
- **Severity:** none (new feature built with these controls)
- **Affected:** `core/src/discovery.rs`, `core/src/client.rs` (public-only agent for kind `public`),
  `app/src-tauri/src/net.rs`, `app/src/components/PublicGateways.tsx`
- **What changed:** adverts are listed only after the same checks as the P2P-AI node (strict JSON, id bound to key,
  ed25519 signature before time, public https URLs, closed `client_access` values); a resolver drops private
  addresses after DNS for directories, probes and every request to a public-list gateway; probe nonces come from the
  OS CSPRNG and replies must be signed; the saved address comes from the verified cache, not the webview; advert text
  is shown as text, links not clickable; caps on every size and count.
- **Why it is secure now:** NIST SC-13 and SC-8, SI-10 (input validation), ASVS V5 (validation) and V12.6 (SSRF);
  the verifier passes the protocol's shared vectors, including all 25 refusal cases.
- **Verification:** HistoryTest runs 2026-11-17_063819Z_core_545bdf4 (41 tests),
  2026-11-17_063823Z_ui-smoke_545bdf4 (37/37), 2026-11-17_063832Z_security-scan_545bdf4 (0 vulnerabilities).

## 2026-11-17 — Phase I2a hardening: gateway keys, TLS and untrusted answers
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-522, CWE-532, CWE-295, CWE-601, CWE-918, CWE-79, CWE-113, CWE-22, CWE-276, CWE-400
- **Severity:** none (new feature built with these controls)
- **Affected:** `core/src/{gateways,client,chats,store}.rs`, `app/src-tauri/src/net.rs`, `app/src/components/{NetworkView,ChatView}.tsx`
- **What changed:** keys only in the OS keychain and never returned to the webview; URL allow-list; TLS always on
  (pinned CA as the only root when set) except a badged loopback dev gateway; no redirects, no environment proxy;
  answers rendered as text only; state files owner-only and re-checked on load; caps on every size and time.
- **Why it is secure now:** NIST IA-5 and SC-8/SC-13, ASVS V9 (communications) and V6 (stored secrets), OWASP LLM01
  (answers treated as untrusted data). See docs/features/gateways-and-chat.md section 3.
- **Verification:** core tests (fake gateway: key in header only, no redirects, status mapping, stream caps, Stop),
  UI smoke test (key never shown, `<img onerror>` in an answer stays text). HistoryTest runs listed in the feature page.

## 2026-11-17 — Accepted risk: zbus 5 helper crates flagged unmaintained (Linux keychain)
- **Type:** accepted risk
- **CVE / CWE / advisory:** RUSTSEC-2026-0370 (zvariant), RUSTSEC-2026-0371 (zbus_names), RUSTSEC-2026-0372
  (zvariant_derive), all "unmaintained", informational; no vulnerability and no CVE.
- **Severity:** no CVSS (informational). KEV no.
- **Affected:** `app/src-tauri/Cargo.lock`, Linux builds only: keyring 4.2.0 -> zbus-secret-service-keyring-store
  1.0.1 -> zbus 5.19.0 -> zvariant 5.15.1, zbus_names 4.3.5.
- **What changed:** nothing. The crates were folded into zbus 6 (its `wire` module) by the same authors; the
  keyring store has not moved to zbus 6 yet. They only encode D-Bus messages to the local Secret Service.
- **Why it is acceptable now:** the D-Bus peer is the user's own session keyring service, not a network party; the
  data is the IDE's own key entries. Windows and macOS builds do not include these crates.
- **Follow-up:** `TODO(security)`: move to a keyring store on zbus 6 when released; cargo audit in CI keeps
  reporting them until then.
- **Verification:** `cargo audit --file app/src-tauri/Cargo.lock`: 0 vulnerabilities, 5 warnings (these 3 plus the
  2 already accepted). HistoryTest run listed in docs/features/gateways-and-chat.md.

## 2026-11-17 — Accepted risk: Object.prototype is not frozen (Monaco needs it writable)
- **Type:** accepted risk
- **CVE / CWE / advisory:** CWE-1321 (prototype pollution); no CVE.
- **Severity:** no score; this is a defence-in-depth setting, not a known vulnerability. KEV no.
- **Affected:** `app/src-tauri/tauri.conf.json` (`app.security.freezePrototype`), phase I1 release builds.
- **What changed:** `freezePrototype` went from `true` to `false`. With it on, Monaco's keyboard code
  (`KeyCodeUtils.toString = ...`) throws "Cannot assign to read only property 'toString'" while the bundle loads, so
  React never mounts and the window stays blank. Found on the Windows PC; the headless UI smoke test missed it
  because it did not apply the freeze.
- **Why it is acceptable now:** the webview runs only the app's own bundled scripts (`script-src 'self'`, no eval,
  no remote sources), so no outside script can pollute prototypes; file text and later model output are rendered as
  text, never run. The Rust commands validate every argument themselves (paths, sizes, versions) and do not trust
  object shapes from the webview. The UI smoke test now applies the freeze whenever the config turns it on, so a
  future Monaco that works with it can be re-enabled safely.
- **Verification:** UI smoke test with the freeze applied: fails with the same TypeError (reproduced); with the
  setting off: 16/16. Windows window check after the fix: see the HistoryTest runs listed in
  `docs/features/editor-shell.md`.

## 2026-11-17 — Accepted risk: two RustSec warnings in Tauri's Linux GTK stack
- **Type:** accepted risk
- **CVE / CWE / advisory:** RUSTSEC-2024-0370 (proc-macro-error unmaintained), RUSTSEC-2024-0429 (glib
  `VariantStrIter` unsoundness). No CVE named by cargo audit.
- **Severity:** warnings, not vulnerabilities (cargo audit 0.22.1, 2026-11-17). CVSS/EPSS not applicable; KEV no.
- **Affected:** `app/src-tauri/Cargo.lock`, pulled in by tauri 2.12.5 through wry and gtk-rs 0.18 on Linux only.
- **What changed:** nothing; the IDE does not call `glib::VariantStrIter`, and proc-macro-error runs only at build
  time. The P2P-AI desktop app has the same pair.
- **Why it is acceptable:** no reachable code path; fixed upstream when Tauri moves off gtk-rs 0.18. CI runs cargo
  audit on every change, so a real vulnerability fails the build.
- **Verification:** `HistoryTest/runs/2026-11-17_045933Z_security-scan_fe528ba`.

## 2026-11-17 — Monaco's vendored DOMPurify replaced by the patched release
- **Type:** CVE remediation (dependency)
- **CVE / CWE / advisory:** GitHub advisories GHSA-p98j-92pf-mc4p, GHSA-6688-9rhm-gjv2, GHSA-cg2g-xh64-v4q7,
  GHSA-mrv2-3pqr-j5jr, GHSA-c6gr-qvv4-5v3f (DOMPurify <= 3.4.16), as reported by `npm audit` on 2026-11-17; CWE-79.
  No CVE IDs were listed by npm audit, so none are named here.
- **Severity:** npm audit rated the dompurify entry critical. CVSS and EPSS not looked up; KEV not checked.
  Reachability in this app is low: Monaco calls DOMPurify with `RETURN_DOM_FRAGMENT` and none of `IN_PLACE`,
  `SAFE_FOR_TEMPLATES` or `PARSER_MEDIA_TYPE` (checked in `monaco-editor/esm/vs/base/browser/domSanitize.js`), which
  the advisories need. Fixed anyway rather than accepted.
- **Affected:** monaco-editor 0.57.0, which pins `dompurify` 3.4.15 and also ships its own copy at
  `esm/vs/base/browser/dompurify/dompurify.js`.
- **What changed:** `app/package.json` adds `dompurify` 3.4.18 and an npm `overrides` entry, and `app/vite.config.ts`
  redirects Monaco's import of its vendored copy to that package, so the bundle contains only 3.4.18.
- **Why it is secure now:** the sanitizer Monaco runs on hover and markdown content is the release with the fixes
  (NIST SI-2 flaw remediation, SSDF RV.2).
- **Verification:** `npm audit` 0 vulnerabilities and `npm ls dompurify` = 3.4.18
  (`HistoryTest/runs/2026-11-17_045808Z_security-scan_fe528ba`); the built bundle has `version=3.4.18` and no
  `3.4.15` (`HistoryTest/runs/2026-11-17_045746Z_webview_fe528ba`); the UI smoke test passes on that bundle
  (`HistoryTest/runs/2026-11-17_045806Z_ui-smoke_fe528ba`). Remove the redirect once a Monaco release ships 3.4.17+.

## 2026-11-17 — Accepted risk: `style-src 'unsafe-inline'` for Monaco
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-79 (defence in depth reduced for styles only)
- **Severity:** low. Scripts stay `script-src 'self'` with no inline scripts or eval, so injected markup cannot run code;
  inline styles allow at most visual tricks or CSS-based data probing within the page.
- **Affected:** `app/src-tauri/tauri.conf.json` CSP.
- **What changed:** Monaco creates `<style>` elements and style attributes at run time, which a strict `style-src 'self'`
  blocks (the editor does not render).
- **Why it is acceptable:** all file text is rendered as text by React and Monaco, not as HTML; there is no remote
  content and `connect-src` allows only Tauri's IPC, so CSS cannot send data out (NIST SC-18 partial).
- **Verification:** UI smoke test under the shipped CSP reports no CSP violations
  (`HistoryTest/runs/2026-11-17_045806Z_ui-smoke_fe528ba`). Revisit with Monaco's nonce support in phase I6.

## 2026-11-17 — Phase I1 controls (hardening)
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none. CWE-22, CWE-59, CWE-73, CWE-367, CWE-400, CWE-1333, CWE-209, CWE-117, CWE-284.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `core/src/workspace.rs`, `app/src-tauri/src/main.rs`, `app/src-tauri/capabilities/default.json`.
- **What changed:** path allow-list and canonical confinement, link refusal on save, versioned atomic saves, caps,
  plain-text search, folder chosen only through the OS picker in Rust, no plugin permissions for the webview, fixed
  error messages and path-free audit lines. Details: [features/editor-shell.md](features/editor-shell.md) section 3.
- **Why it is secure now:** NIST AC-6, AU-3, SI-10; ASVS V12.3.1, V14.4.
- **Verification:** `HistoryTest/runs/2026-11-17_045740Z_core_fe528ba` (10 unit tests with malicious paths, links,
  sizes and conflicts), `HistoryTest/runs/2026-11-17_045806Z_ui-smoke_fe528ba`.

## 2026-12-08 — ADE board: model cannot finish work without evidence
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-284, CWE-345, CWE-862, CWE-20, CWE-22
- **Severity:** not scored (new opt-in feature); KEV: not applicable
- **Affected:** `core/src/ade.rs`, `core/src/ext_detail.rs` (new, not yet wired to the window)
- **What changed:** person-only approve/record/remove/instructions; completion bound to the approved command digest; capped, validated input; https-only link filter for registry text
- **Why it is secure now:** deny by default, least privilege (NIST AC-6), evidence before done (SA-11), input validation (SI-10)
- **Verification:** `cargo test --lib -- ade ext_detail` (see changelog for the HistoryTest run)

## 2026-12-08 — Agent workspace in the window: model reply blocks run as the model only
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-862, CWE-79, CWE-601, CWE-400, CWE-22
- **Severity:** not scored (new opt-in feature, default off); KEV: not applicable
- **Affected:** `app/src-tauri/src/ade.rs`, `AgentWorkspaceView.tsx`, `ExtDetailPanel.tsx`, `ChatView.tsx`, `core/src/ade.rs`, `core/src/workspace.rs`
- **What changed:** `ade_apply_reply` fixes the actor to the model (prompt-injected blocks cannot approve or finish work); reply and block sizes capped; board file named by a SHA-256 folder key; registry links shown as text, never navigated; all text rendered by React as text
- **Why it is secure now:** least privilege (NIST AC-6), OWASP LLM01 mitigation, output encoding (ASVS V5.3), input bounds (SI-10)
- **Verification:** core unit tests and UI smoke 140/140 — `HistoryTest/runs/2026-12-08_071351Z_ade-board_ea1b5fb`, `..._ui-smoke_ea1b5fb`

## 2026-12-08 — Licence refusals and receipts: code-only matching, allow-listed headers
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-209, CWE-117, CWE-79, CWE-113, CWE-345, CWE-400
- **Severity:** not scored; KEV: not applicable
- **Affected:** `core/src/licence.rs`, `core/src/client.rs`, `vscode-extension/src/gateway/licence.ts`, `vscode-extension/src/gateway/client.ts`, `app/src/components/ChatView.tsx`
- **What changed:** 403/503 bodies (≤4 KiB) are matched by error code against a fixed table; body text is never shown; `licence_conflict` is trusted only at 403 and other licence codes only at 503; receipt headers pass SPDX and obligation allow-lists
- **Why it is secure now:** fixed error messages (ASVS V7.4), input validation (NIST SI-10), output encoding (ASVS V5.3)
- **Verification:** core `cargo test`, extension `npm test`, UI smoke — `HistoryTest/runs/2026-12-08_071908Z_core_42eec38`, `..._071922Z_vscode-extension_42eec38`, `..._071923Z_ui-smoke_42eec38`

## 2026-12-08 — Agent workspace check runs bound to the approved command
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-367, CWE-78
- **Severity:** not scored (opt-in feature); KEV: not applicable
- **Affected:** `app/src-tauri/src/ade.rs` (`ade_check_run`), `core/src/ade.rs` (`checkRecord` digest)
- **What changed:** a check runs only when its approval equals the digest of its current argv + workdir; the result is recorded with the digest of the command that ran, so a check edited mid-run is refused; runs reuse Run and test's checked request, runners and one-at-a-time flag
- **Why it is secure now:** NIST SA-11 evidence, AC-6 least privilege; no shell (CWE-78)
- **Verification:** `cargo test --lib ade` and UI smoke 143/143 (see changelog entry for the runs)

## 2026-12-08 — Install from a local .vsix (accepted risk with explicit confirmation)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-494, CWE-22, CWE-400
- **Severity:** not scored; KEV: not applicable
- **Affected:** `core/src/extensions.rs` (`install_local`, `place`), `app/src-tauri/src/ade.rs` (`ext_install_local`), `ExtensionsView.tsx`
- **What changed:** a person-picked `.vsix` installs without a registry signature (none exists for a file). Controls kept: OS file dialog only, ≤ 50 MiB regular file, zip-slip and manifest checks, proposed-API refusal; code extensions need a second explicit tick; entries marked `local` and shown "from file, not verified"; web extensions still start without internet
- **Why it is acceptable:** the person chooses the file deliberately (NIST CM-11 user-installed software); declarative-only by default (deny by default)
- **Verification:** `installs_a_local_vsix_marked_unverified_hx8`, UI smoke 147/147 — `HistoryTest/runs/2026-12-08_072924Z_core_a055104`, `..._072939Z_ui-smoke_a055104`

## 2026-12-08 — serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650)
- **Type:** CVE remediation
- **CVE / CWE / advisory:** RUSTSEC-2026-0650 (stack overflow parsing untrusted `Value`), RUSTSEC-2026-0649 (`RawValue` from map skips validation); CWE-674, CWE-20
- **Severity:** no CVSS in the RustSec entries as shown by cargo audit; EPSS n/a; KEV: not listed
- **Affected:** `core` and `app/src-tauri` with serde_json 1.0.154
- **What changed:** serde_json 1.0.157 in both lockfiles (core `Cargo.toml` floor raised); pin-project-lite 0.2.17 (yanked) -> 0.2.19
- **Why it is secure now:** patched versions per the advisories (SSDF PW.4, RV.2)
- **Verification:** `cargo audit` core: 0 findings; Tauri shell: 0 vulnerabilities, 6 allowed GTK3 warnings (AUD-IDE-02); core tests 171 pass — `HistoryTest/runs/2026-12-08_073457Z_security-sca_b0393a1`, `..._073458Z_security-sca_b0393a1`
