# IDE Dev-Orchestrator: sidecar, slot board, sandbox setup pages (PRC-F-23, ADR-039 M7)

Status 2026-12-12: **core, Tauri commands and the page built and tested in the cloud** (`core/src/dev_orch.rs`, 6 tests;
`app/src-tauri/src/devorch.rs`; `app/src/components/DevOrchView.tsx`); opt-in, off by default. Since 2026-12-26 it also starts the real Go gateway, tried on
Linux (section 6). Gateway side:
P2P-AI `docs/features/dev-orchestrator.md`.

## 1. Overview

A person with several computers can make the IDE the owner of a private Dev-Orchestrator: the P2P-AI Go gateway in
`GATEWAY_ROLE=dev-orchestrator`, started by the IDE as a loopback-only child ("sidecar"). Nodes fill model and tools slots.
The IDE shows the slot board, "My sandboxes" (which node offers which sandbox OS), release/unblock actions, and prints the
`deploy/volunteer/setup.sh` command lines for the other computers. The Routing pages ([ide-routing-pages.md](ide-routing-pages.md)) talk to the same sidecar.

## 2. How it works

```mermaid
flowchart LR
  UI[Dev-Orchestrator view] --> C[core dev_orch]
  C -->|verify path + SHA-256, cleared env, own process group| G[Go gateway sidecar 127.0.0.1]
  C -->|loopback client, per-launch admin key| G
  G --> B[GET /v1/admin/orchestrator/slots] --> C
  N[nodes: own machines, helpers with a slot invitation] --> G
```

* `Settings` (`dev-orchestrator.json`): `enabled` (false), `program_path` + `program_sha256`, `port` (18080), `node_port` (18090), `slots` (lowered caps by pool key).
* `sidecar_env` sets the lock-down the gateway demands (`FEDERATION=off`, `FEDERATION_HUB=off`, `MASTER=off`, no hub URL,
  no client access, `NODE_OPEN_ENROLLMENT=false`, advertising off), loopback listen addresses, the routing file and block list.
* `parse_slot_board` reads the board; `my_sandboxes` makes one row per node and sandbox OS; `peer_body` builds release/unblock bodies.
* `setup_steps` returns three command lines (host, helper with slot invitation, own sandbox with `--node-role tools`). The IDE only displays them.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A planted or swapped gateway program | Pinned absolute path and SHA-256, re-checked at each start; not on PATH, not in the open folder, not group/other-writable | CWE-494, CWE-426 |
| The hub becomes a public gateway | Lock-down env always set; loopback only; the gateway also refuses to start otherwise | NIST AC-6, SC-7, CWE-1188 |
| Raised slot caps | Caps only lowered, unknown pools refused, tools-per-OS not above tools | NIST AC-6, CWE-20 |
| Admin key theft | 256-bit CSPRNG key per launch, memory only, never written or logged; child gets a cleared environment and null stdio | CWE-330, CWE-312, CWE-532 |
| Hostile node names / numbers on the board | Cleaned, capped, ids must be 40 hex, numbers clamped, labelled "claimed" | CWE-117, CWE-79, CWE-190, CWE-400 |
| Command injection through setup pages | Host and pool names allow-listed; output is a word list the IDE never runs | CWE-78, CWE-88 |

Accepted: the admin key is in the child's environment (same-user readable). The gateway program's own CVE status is P2P-AI's.

## 4. How to use it

Core API: `dev_orch::save(dir, &Settings{enabled:true, program_path, program_sha256, ..})`, `Sidecar::start(dir, Some(root))`,
`sidecar.wait_ready(20)`, `dev_orch::read_board(&sidecar.client()?)`, `setup_steps("orch.example.org", &slots)`.

## 5. Dependencies

No new crates (serde, getrandom, libc, sha2 already locked). No live CVE lookup (no new dependency).

## 6. Limitations and known risks

* **Start works with the real gateway since 2026-12-26**, tried on Linux with the public source: the IDE now makes the
  enrolment token that the gateway asks for, once, from 256 random bits, and names the file in which the gateway makes its own
  node key. Both stay the same between starts, because attached nodes hold them, and lie in files that only the owner can read,
  in the sidecar's data folder (CWE-798, CWE-732). Only the admin key is new at each start and only in memory. The test needs
  the program: `P2PIDE_REAL_GATEWAY=<path> cargo test --lib real_gateway -- --ignored`.
* **(PC)/(HW):** start it on Windows, attach a real node, watch the board; "Run and test on My Dev-Orchestrator" end to end; live helper attachment over the gateway's TLS or relay setup.
* **Done 2026-12-12:** Tauri commands (`devorch_get/set/start/stop/board/peer_action/setup_steps`) and the page (activity bar
  "Dev-Orchestrator (opt-in)"): off switch, pinned program path and SHA-256 (with **Browse…** and **Pin this file**), ports, lower-only slot caps, Start/Stop, slot
  board, My sandboxes, release/unblock, setup command lines (display only). Checks mirrored in `app/src/lib/devorch.ts`; the core stays the authority.
  Commands reach only the loopback sidecar (CWE-918), take no path or URL from the webview, and stop the sidecar at app exit.
* **Done 2027-01-01 (pure-code `BUILD`):** `PublicAdvertListing` model, closed-schema validator (`validate_advert_listing`,
  `parse_advert_listing_json`, bounded `parse_advert_listing_response`, 13-key ADR-039 `OPEN_SLOT_CAPS`), and loopback-only draft reader
  (`read_advert_listing_draft` against `GET /v1/admin/orchestrator/slots` with `require_loopback` and 64 KiB cap) in `core/src/dev_orch.rs`,
  wired through `devorch_advert_validate` and `devorch_advert_preview` in `app/src-tauri/src/devorch.rs` and `app/src/ipc.ts`. Unsigned
  drafts never grant trust and never turn on `GATEWAY_DISCOVERY_ADVERTISE`. (Windows sidecar launch implemented and verified 2026-12-24 using `CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`, and `.exe` + non-UNC disk-path enforcement.)
* **(BUILD)/(PC)/(HW):** live directory publication (`GATEWAY_DISCOVERY_ADVERTISE=on` with signed adverts + directory account flow) and attaching helpers from other computers over the gateway's TLS or relay setup.
* The slot board shape is read from the gateway's Go source of 2026-12-07; a changed shape shows an empty board, never a crash.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| the Dev-Orchestrator is off | enable it in settings |
| the helper file does not match its SHA-256 (program) | re-pin after an update |
| a slot cap can only be lowered | use a number at or below the default |
| the Dev-Orchestrator program could not be started | wrong file or port in use |

## 8. Test evidence

App: `cargo check --locked` in `app/src-tauri` (builds against GTK/WebKit), `cargo test` there (5 command checks), `npm test` (devorch.test.ts: hostile hosts, peer ids, paths, caps), `tsc --noEmit`. Core: `cargo test dev_orch` in `core/`: 6 tests (off by default, caps only down, locked-down env, pinned start with cleared env and stop, defensive board parsing, loopback calls with the admin key against a stand-in server, allow-listed peers and setup lines). Run: [core, 2026-12-12](../../HistoryTest/runs/2026-12-12_144507Z_core_82ce609/RUN.md), 235 passed in total.
