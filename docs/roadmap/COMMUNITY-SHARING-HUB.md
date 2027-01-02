# Community sharing hub: IDE side (CSH rows)

Status: **Done** (2026-12-22). CSH-23 browse, search, item view, workspace install and publishing from the workspace
are built; the desktop window still needs a look on a PC. Feature page: [../features/community-panel.md](../features/community-panel.md). The full plan, format and owner decisions live in nexus-engine
[`docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md).
This page lists only the rows this repository owns.

## What the hub is

One signed, content-addressed package format (`nexus-share-v1`) for every shareable NEXUS item: quorums, LoRA
adapters (with "which model is this for / what else does it fit" grades), skills, MoE router setups, redacted
settings, MCP toolkits, prompts, runtime presets, embodied and NXDB packs, and model files. Items carry a summary, a
Markdown README preview, categories and tags, and are searchable. Content is served by many providers: the publisher,
users who seed, volunteers holding time-limited **leases**, gateways and federation hubs, and optionally public IPFS.
Nobody has to be trusted for the bytes: every block is hashed by the reader.

## What this repository builds

| Id | Status | Task |
|---|---|---|
| CSH-23 | Done (2026-12-22) | Community panel in the IDE: browse, search, preview (safe Markdown) and install skills, MCP toolkits, prompts, workflows and quorums into the workspace; publish from the workspace with the same redaction wizard as NEXUS Desktop; LoRA and model items open in NEXUS. Installs never run scripts; MCP servers from a package are listed, not started, until the user approves them |
| CSH-33 | Done (2026-12-26) | Scores on an opened item: benchmark scores of models and adapters (NBS-29), the replay score of packs, votes for the rest |
| CSH-53 | Done (2026-12-26) | The kind `collection` can be searched and opened; NEXUS shows what is in it |

Depends on nexus-engine CSH-1..CSH-10 (format, validators, index, renderer).

## Security notes

CWE-345/347 (signed manifests, hashed blocks), CWE-400/770 (caps and rate limits), CWE-79 (Markdown rendered safely
by clients, never as HTML by the gateway), CWE-502 (no pickle weights), CWE-732 (owner-only storage), CWE-117/532
(log hygiene). Revocation lists come from the Private master (CSH-18).
