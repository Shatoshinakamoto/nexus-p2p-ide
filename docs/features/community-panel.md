# Community panel (CSH-23, CSH-33)

Status: **Done** (2026-12-22). Browse, search, item view, workspace install, and publishing from the workspace with a
redaction review. Not yet looked at in the desktop window on a PC. Plan: nexus-engine `docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`;
this repository's rows: [../roadmap/COMMUNITY-SHARING-HUB.md](../roadmap/COMMUNITY-SHARING-HUB.md).

## 1. Overview

The **Community hub** view (activity bar, share icon) lists items shared on the active gateway's community hub:
skills, prompts, workflows, quorums, MoE router setups, MCP toolkits, LoRA adapters, packs and models. You can search
by text, kind and category, keep to verified publishers, and turn mature (18+) items on. Opening an item shows its
signed manifest: summary, licence, publisher, signature type, files with sizes and the README as plain text. Text
kinds install into the open folder; LoRA adapters, models, packs and collections open in NEXUS (Swarm page > Community share).

The **Publish** tab goes the other way: it makes a signed package from a folder or files of the open workspace, shows
what was cleaned out of it first, and can then list it on the active gateway's hub.

## 2. How it works

```mermaid
flowchart LR
  UI[CommunityPanel.tsx] -- cid / search values --> Shell[src-tauri community.rs]
  Shell -- GET /v1/hub/listings --> GW[(active gateway hub)]
  Shell -- GET /v1/hub/listings/{cid} --> GW
  Shell --> Core[core community.rs: verify CID + signature]
  Core -- install plan --> UI
  Shell -- OS folder dialog --> Src[package folder NEXUS fetched]
  Core -- hash-checked text files --> WS[.nexus/community/kind/name-version]
```

- `core/src/community.rs`: `search` builds `/v1/hub/listings?...` from checked values; `fetch_manifest` gets one
  manifest and `verify_manifest` recomputes its CIDv1 (raw, sha2-256) over the RFC 8785 canonical form, then checks
  the Ed25519 signature (v1) or the Ed25519 half of a hybrid v2 signature; `install_plan` says where an item goes;
  `install_into_workspace` copies files.
- `app/src-tauri/src/community.rs`: Tauri commands `community_search`, `community_item`, `community_install`.
- `app/src/components/CommunityPanel.tsx` and `app/src/ipc.ts` wrappers.

### Scores of an item (CSH-33)

Opening an item shows the one kind of score it has. The same rule as in NEXUS Desktop: packs take no votes.

| Kind | Score | Read from |
|---|---|---|
| `model`, `lora` | Universal Score and one score per type of model (0 to 1000), the share published elsewhere, up to 3 models with the closest Universal Score; for an adapter the difference to the base model its publisher names | your scores file ([benchmark-scores.md](benchmark-scores.md)) |
| `embodied-pack`, `nxdb-pack` | replay score, how many replays worked and failed, a warning when a newer version of the app breaks it | `GET /v1/embodied/hub?cid=` on the active gateway |
| all others | "It works here" votes, alone and per model the voters used it with (at most 20 rows) | `GET /v1/hub/listings/{cid}/votes` on the active gateway |

`core/src/community_scores.rs` finds benchmark scores by content id only: the package's own, or that of its one file that is
neither a document nor a record under `evidence/`. A package with two content files has no such file and shows no score of one
of them. The command `community_scores` fetches and verifies the manifest again. `CommunityScores.tsx` and
`lib/communityScores.ts` say with every number whose it is. An item without scores can still be read and installed.

### Who taught an adapter (DST-11)

nexus-engine lets one model teach another when benchmarks prove that it is better at something, and writes signed records of it.
If the active gateway carries these records (training board, `GATEWAY_TRAIN_BOARD=on` in nexus-p2p-network), an opened `lora`
or `model` item has a section **Training**:

| Line | From the signed record |
|---|---|
| who taught whom, which skill, how much better the teacher was and on how many questions | plan |
| right answers and loss on held-out rows, before and after; whether the difference is clear | result |
| benchmarks without and with the adapter | effect |
| how many other keys measured the lesson again, and whether they agree | checks |
| the key that signed the lesson, and whether it is the key that published the package | result |

`core/src/training_lineage.rs` looks for the content id of the package's one weights file (same rule as for scores), then
fetches each record and checks its content id, signature and kind. The gateway's list only says where to look. At most 3 lessons
are shown. The command is `community_lineage`; `CommunityLineage.tsx` and `lib/communityLineage.ts` write the lines. The IDE
only reads: it neither trains nor signs.

Workspace kinds: `skill`, `prompt`, `workflow`, `quorum`, `router`, `mcp`. They install to
`.nexus/community/<kind>/<name>-<version>/` in the open folder.

### Publishing

```mermaid
flowchart LR
  Form[PublishPanel.tsx form] -- checked fields --> Core[core community_publish.rs]
  WS[(open folder)] -- capped reads, no links --> Copy[private draft copy]
  Core -- argument vector, limits --> NS[nexus-share pack + verify]
  Copy --> NS --> Draft[signed draft]
  Draft -- CID, signature, every hash --> Core
  Core -- rule, file, line --> Review[redaction review]
  Review -- tick + Make package --> Done[community/published/kind/name-version]
  Done -- separate List button --> Hub[(POST /v1/hub/listings)]
```

- `core/src/community_publish.rs` checks the form, copies the chosen files into a private draft folder and runs
  nexus-engine's `nexus-share pack`. Cleaning, licence and content rules, signing and the CAR format are
  `nexus-share`'s; the IDE has no second copy of them. `nexus-share` has no report-only mode, so the draft is a
  complete package in the app's data folder that is deleted unless you confirm it.
- Files with a hidden name (`.env`, `id_rsa`, `*.pem` and the rest of the assistant's list) are left out of a chosen folder and
  refused when picked by hand. A file with a second name (a hard link) is refused, because the other name may be a hidden one
  (CWE-200, CWE-59).
- The result is checked with the same verifier that Browse uses, plus `nexus-share verify` (CAR blocks and, for a
  hybrid signature, the ML-DSA-65 half).
- `nexus-share` reports a count per file. The IDE compares its own copy with the cleaned one to name the line and the
  rule. It never shows the text. Places it cannot name are listed for the file as a whole.
- The cleaned files are searched once more with the IDE's own scanner
  ([transcript-secret-redactor.md](transcript-secret-redactor.md)).
- `app/src-tauri/src/community_publish.rs`: commands `community_publish_status`, `_tool`, `_pick`, `_review`,
  `_confirm`, `_discard`, `_list`. `app/src/components/PublishPanel.tsx`: the tab.

A finished package folder holds `manifest.json`, `content.car`, `redaction-report.json` and `content/` (the cleaned
files, checked against the signed hashes; **Install…** in another copy of the IDE can use this folder). The package itself
is `manifest.json` + `content.car`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Forged or swapped manifest | CID recomputed from canonical bytes; Ed25519 signature checked; the install command fetches and checks the manifest again, the webview only sends the CID | CWE-345, CWE-347, NIST SI-7 |
| Tampered package files | Every file's size and SHA-256 must match the manifest before anything is written | CWE-494, NIST SI-7 |
| Path traversal / links | Manifest paths allow-listed; links anywhere in the source path refused; writes through cap-std beneath the workspace root; nothing is overwritten | CWE-22, CWE-59, CWE-73 |
| Running untrusted code | Nothing is executed; packages with scripts need an explicit tick; MCP servers are never started | OWASP LLM06, NIST AC-6, CM-7 |
| Script injection in the view | All values are React text; README shown as plain preformatted text; no remote images or links | CWE-79, ASVS V5.3 |
| Oversized answers or packages | 2 MiB answer cap, manifest cap 256 KiB, file count and size caps, one install at a time | CWE-400, CWE-770 |
| Log leaks | Audit lines use fixed words only (`install_started`, `installed`, `install_refused`) | NIST AU-2, CWE-117, CWE-532 |
| A package borrows the score of a better one | Benchmark scores are found by content id, never by the name or title the publisher chose; the base is labelled as the one the publisher names; a pack row for another item is ignored | CWE-345 |
| A gateway sends nonsense as a score | Whole counts up to 1,000,000,000, scores 0 to 1, at most 20 rows, control characters and marks that turn the reading direction removed; anything else is "no score" | CWE-20, CWE-451, CWE-636, CWE-770 |
| A false story about where an adapter comes from | Everything shown comes from a record whose content id, signature and kind were checked and that names exactly this file. Anybody can sign a record, so the key is shown with whether it is the publisher's; nobody counts as a check of their own lesson; a lesson without checks says so | CWE-345, CWE-347, NIST AU-10 |
| Revoked items | The gateway drops items on the Private master's signed revocation list (P2P-AI CSH-18 reader) | NIST SI-3 |

Publishing adds:

| Threat | Control | Reference |
|---|---|---|
| A key or personal detail leaves with the package | `nexus-share` cleans the copy; a second search blocks the package while a known key shape is left; files nobody could search are named; the person must tick that the list was read; hidden files (`.env`, `.git`) are never taken; title, summary and file names are searched too | CWE-200, CWE-532, CWE-798, OWASP LLM02 |
| The review itself leaks the secret | Findings hold rule, file, line and count only; the program's output is never passed on, its error code picks a fixed sentence; the uncleaned copy is deleted before the review is shown | CWE-209, CWE-532, NIST AU-9 |
| Files from outside the folder | Relative paths allow-listed, canonicalised and confirmed beneath the workspace root; any link refused; reads through cap-std | CWE-22, CWE-59, CWE-367 |
| Command or option injection | Argument vector, no shell; every field allow-listed; no value may start with `-`; the source is an absolute path made by the IDE; files whose name starts with `-` refused; `.exe` only on Windows (no batch files) | CWE-78, CWE-88 |
| A planted `nexus-share` | Chosen in the OS dialog, else absolute PATH entries only; never inside the open folder, also through a link; refused when other accounts can write it (Unix); must answer like `nexus-share` first; cleared environment | CWE-426, CWE-427, CWE-732 |
| A program that hangs, floods or lies | 120 s, 1 MiB of output, 64 KiB of errors, then its process group is ended; name, texts, licence, file list, hashes, CID and signature compared with what was asked | CWE-400, CWE-345, CWE-347, NIST SI-7 |
| Draft swapped between review and confirm | Manifest CID, CAR SHA-256 and every file checked again on confirm; an existing package is never replaced | CWE-367, CWE-73 |
| Sending without wanting to | Listing is its own button that names the gateway; refused if the active gateway changed since; only a package from this computer, found by its content id, is sent | OWASP LLM06, NIST AC-6 |

Accepted risk: finding secrets works on patterns and cannot be complete. Read your files before you share them.

Binary files are left out of a workspace install (text only). The ML-DSA-65 half of a hybrid signature is not
checked here (`pq_checked: false`, shown as "post-quantum half checked by NEXUS"): `TODO(security)` once a vetted
pure-Rust ML-DSA crate is in the IDE's dependency set.

## 4. How to use it

1. Add a gateway in **Gateways** and make it active. The gateway must run the hub (`GATEWAY_HUB=on`).
2. Open **Community hub**, type a search and press **Search**. Pick a kind or category to narrow it.
3. Click an item to read it. For skills, prompts, workflows, quorums, routers and MCP toolkits: fetch the package in
   NEXUS first (Swarm > Community share > Fetch), open a folder in the IDE, press **Install…** and pick the package
   folder NEXUS fetched. The files appear under `.nexus/community/`.

**Publish**

1. Get `nexus-share` once: in a nexus-engine checkout run `cargo build --release -p nexus-share`, then put
   `target/release/nexus-share` on your PATH, or press **Choose nexus-share…**
   ([setting](../configuration/community-publish.md)). Its options:
   [nexus-share.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/commands/nexus-share.md).
2. **Community hub > Publish**: name one folder, or files, inside the open folder. Fill in kind, name, version, title,
   summary, licence and, if you like, categories (default: the kind's own). Press **Review package**.
3. Read the review. `removed` was cleaned in the copy, `read this yourself` could not be judged, `must be fixed` stops
   the package. Your own files are never changed.
4. Tick the line and press **Make package**. The folder is shown under **My packages**.
5. Optional: **List on (gateway)** sends the signed manifest to the hub. The files stay on your computer; seed the
   folder in NEXUS (Swarm > Community share) so others can fetch them.

Packages are signed with the publisher key in `~/.nexus/share-keys`, the folder `nexus-share` documents, made on first use
by `nexus-share`. The IDE only passes the folder's name. Keep a copy: hubs tie a name to this key.

## 5. Dependencies

Publishing needs the external program `nexus-share` (nexus-engine, Apache-2.0, tested with commit `609e30f`,
2026-12-22); it is not bundled. No new library dependencies. Uses `ed25519-dalek`, `sha2`, `serde_json`, `cap-std`, `ureq` already pinned in `core/Cargo.lock`
and `tauri`, `tauri-plugin-dialog` in `app/src-tauri/Cargo.lock`. `cargo audit` runs in the CI replay
(2026-12-22).

## 6. Limitations and known risks

- Publishing covers the text kinds the IDE installs (skill, prompt, workflow, quorum, router, mcp), at most 500 files,
  5 MiB each, 50 MiB in all. LoRA adapters, models, datasets, tags, parent versions and pointer-only listings: use
  `nexus-share` directly.
- `nexus-share` cleans only the file types it knows as text, and not the title and summary; the IDE says which files
  were not cleaned and searches the texts itself.
- If the IDE is ended by force during a review, the draft (with an uncleaned copy) stays in the app's data folder until
  the next review after 24 hours. Delete `community/drafts/` to remove it at once.
- On Windows the program's file rights are not checked (its place is).
- The post-quantum half of a hybrid signature is not checked in the IDE (see above); the Ed25519 half is.
- The IDE does not fetch package bytes itself; it installs from the folder NEXUS fetched, after checking every hash.
- Votes and replay scores are the gateway's counts. The IDE does not check the signatures of single votes; NEXUS Desktop does.
- A training record is its signer's word. The IDE does not recompute the benchmarks behind it; `nexus-distil audit` does. Records
  of plain LoRA jobs without a teacher are not shown.
- The scores file holds no links to the sources of published results, so the view states their share only. You vote in NEXUS Desktop.
- Trust in a publisher key is the person's choice; "verified" means the key is bound to a contributor account.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `add a gateway in the Gateways view first` | Add and activate a gateway. |
| `open a folder first` | Open a folder before installing. |
| `the package folder contains a link` | Pick the real folder, not a shortcut or a folder holding links. |
| a hash or size mismatch | The folder is not the package this manifest names; fetch it again in NEXUS. |
| `nexus-share was not found on this computer` | Build or install it (section 4) and choose it in the Publish tab. |
| `that program is not a nexus-share this IDE can use` | Too old: it must know `--apply-redaction` and `--keep-staged`. |
| `links are not published` | Replace the link with the real file, or leave it out. |
| `A key or token is still in the files` | Remove it from your file (the review names file and line), and replace the key if it was real. |
| `you already made a package with this name and version` | Raise the version, or delete the folder shown under My packages. |
| the hub refused it (already listed a different package) | Raise the version and make the package again. |
| `No benchmark scores: choose a scores file ...` | Choose the file of `nexus-bench export` in **Gateways > Benchmark scores**. |
| `Your scores file has no entry for exactly this package` | Nobody benchmarked these exact files, or your file is older; write it again. |
| `Scores could not be read: ...` | The gateway did not answer or has no page for this. The item itself is not affected. |
| `The active gateway keeps no training records.` | Its operator has not switched the training board on. |
| `No training record about exactly this file ...` | It was not made in such a lesson, or nobody posted the records to this gateway (`p2pai train push`). |
| `another install is running` | Wait for the first install to finish. |

## 8. Test evidence

Lineage of an adapter (DST-11), 2026-12-26: [2026-12-26_222216Z_core_48b0660](../../HistoryTest/runs/2026-12-26_222216Z_core_48b0660/RUN.md) (core, 719 tests; clippy of core and shell); [2026-12-26_222426Z_app_48b0660](../../HistoryTest/runs/2026-12-26_222426Z_app_48b0660/RUN.md) (49 window tests, 362 browser checks, scripts). Not tried against a running training board from the window.

Scores (CSH-33) and collections (CSH-53), 2026-12-26: [2026-12-26_174647Z_core_6ca8f6e](../../HistoryTest/runs/2026-12-26_174647Z_core_6ca8f6e/RUN.md) (core, 685 tests); [2026-12-26_174805Z_app_6ca8f6e](../../HistoryTest/runs/2026-12-26_174805Z_app_6ca8f6e/RUN.md) (shell, 35 window tests, 333 browser checks, scripts); [2026-12-26_174637Z_community_6ca8f6e](../../HistoryTest/runs/2026-12-26_174637Z_community_6ca8f6e/RUN.md) (real `nexus-share` and a real hub: list, vote, read the count).

`core/tests/community.rs` (real signed vectors from nexus-share, tamper, CID mismatch, link refusal, signed skill
install) and lib tests in `core/src/community.rs`; ui-smoke.
[2026-12-22_055950Z_community_ab12117](../../HistoryTest/runs/2026-12-22_055950Z_community_ab12117/RUN.md).

Publishing: `core/tests/community_publish.rs` (path escapes, links, option-like names, endless output, a program that
never ends or lies, a missed secret, listing), lib tests in `core/src/community_publish.rs`, nine ui-smoke checks, and
`real_nexus_share_end_to_end` with the real `nexus-share` and a real Go gateway hub on loopback:
`NEXUS_SHARE_BIN=/path/to/nexus-share cargo test --test community_publish -- --ignored` (add `HUB_PORT` and `HUB_KEY`
for the hub part). [2026-12-22_080046Z_community_62e10d9](../../HistoryTest/runs/2026-12-22_080046Z_community_62e10d9/RUN.md).
