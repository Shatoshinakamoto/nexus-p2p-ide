# Community panel (CSH-23)

Status: **Partial** (2026-12-22). Browse, search, item view and workspace install are built. Publishing from the
workspace (the redaction wizard) is still open. Plan: nexus-engine `docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`;
this repository's rows: [../roadmap/COMMUNITY-SHARING-HUB.md](../roadmap/COMMUNITY-SHARING-HUB.md).

## 1. Overview

The **Community hub** view (activity bar, share icon) lists items shared on the active gateway's community hub:
skills, prompts, workflows, quorums, MoE router setups, MCP toolkits, LoRA adapters, packs and models. You can search
by text, kind and category, keep to verified publishers, and turn mature (18+) items on. Opening an item shows its
signed manifest: summary, licence, publisher, signature type, files with sizes and the README as plain text. Text
kinds install into the open folder; LoRA adapters, models and packs open in NEXUS (Swarm page > Community share).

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

Workspace kinds: `skill`, `prompt`, `workflow`, `quorum`, `router`, `mcp`. They install to
`.nexus/community/<kind>/<name>-<version>/` in the open folder.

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
| Revoked items | The gateway drops items on the Private master's signed revocation list (P2P-AI CSH-18 reader) | NIST SI-3 |

Binary files are left out of a workspace install (text only). The ML-DSA-65 half of a hybrid signature is not
checked here (`pq_checked: false`, shown as "post-quantum half checked by NEXUS"): `TODO(security)` once a vetted
pure-Rust ML-DSA crate is in the IDE's dependency set.

## 4. How to use it

1. Add a gateway in **Gateways** and make it active. The gateway must run the hub (`GATEWAY_HUB=on`).
2. Open **Community hub**, type a search and press **Search**. Pick a kind or category to narrow it.
3. Click an item to read it. For skills, prompts, workflows, quorums, routers and MCP toolkits: fetch the package in
   NEXUS first (Swarm > Community share > Fetch), open a folder in the IDE, press **Install…** and pick the package
   folder NEXUS fetched. The files appear under `.nexus/community/`.

## 5. Dependencies

No new dependencies. Uses `ed25519-dalek`, `sha2`, `serde_json`, `cap-std`, `ureq` already pinned in `core/Cargo.lock`
and `tauri`, `tauri-plugin-dialog` in `app/src-tauri/Cargo.lock`. `cargo audit` runs in the CI replay
(2026-12-22).

## 6. Limitations and known risks

- Publishing from the workspace is not built yet (CSH-23 remainder).
- The post-quantum half of a hybrid signature is not checked in the IDE (see above); the Ed25519 half is.
- The IDE does not fetch package bytes itself; it installs from the folder NEXUS fetched, after checking every hash.
- Trust in a publisher key is the person's choice; "verified" means the key is bound to a contributor account.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `add a gateway in the Gateways view first` | Add and activate a gateway. |
| `open a folder first` | Open a folder before installing. |
| `the package folder contains a link` | Pick the real folder, not a shortcut or a folder holding links. |
| a hash or size mismatch | The folder is not the package this manifest names; fetch it again in NEXUS. |
| `another install is running` | Wait for the first install to finish. |

## 8. Test evidence

`core/tests/community.rs` (real signed vectors from nexus-share, tamper, CID mismatch, link refusal, signed skill
install) and lib tests in `core/src/community.rs`; ui-smoke. Run folder: see `HistoryTest/runs/` entry for this
change (area `community`).
