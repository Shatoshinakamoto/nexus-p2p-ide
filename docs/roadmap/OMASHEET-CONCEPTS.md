# Omasheet concepts: rows for nexus-p2p-ide (OMS plan)

Status: **Built** (2026-12-26; planned 2026-12-21). The full plan, with the 17 concepts studied from
[omasheet](https://github.com/librasteve/omasheet) (MIT; ideas only, no code copied) and the rows of every repo, lives
in nexus-engine: [docs/roadmap/OMASHEET-CONCEPTS-PLAN.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/OMASHEET-CONCEPTS-PLAN.md). The shared `.nxs` sheet format (OMS-X1) is
specified once, in [nexus-engine docs/files/nxs-sheet-format.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/nxs-sheet-format.md); its first implementation is
`crates/nexus-sheet` in nexus-engine (OMS-E1, built 2026-12-21).

This page copies this repo's rows so they can be ticked here. Rule kept from the owner (2026-12-06, amended
2026-12-13): a row is built only where a measurement shows a gain on the speed / accuracy / usage triangle, and
anything kept that is slower is switchable.

## 3.4 nexus-p2p-ide (OMS-I)

| Row | What | Measure | Status |
|---|---|---|---|
| OMS-I1 | `.nxs` language support: highlighting, lint diagnostics as squiggles with the `help:` text as a quick-fix hint, inline computed values | Editor test | **Built 2026-12-26.** Window checks "OMS-I1" |
| OMS-I2 | Sheet grid panel + Markdown preview that renders `{{ }}` live | Click-through | **Built 2026-12-26.** Window checks "OMS-I2" |
| OMS-I3 | ADE checker registry (OMS-E6 shared): a mission step that edits a structured file runs its checker; the board card cannot close until clean | Mission tests | **Built 2026-12-26.** Core tests in `agent`, `ade`, `checkers`; window checks "OMS-I3" |
| OMS-I4 | Spec-change cards: proposal / tasks / spec delta / numbered decisions as an ADE board item type, archived as built or superseded | Board export round-trip | **Built 2026-12-26.** Core tests in `ade` (export and import); window checks "OMS-I4" |

How it works: [features/sheets-and-checkers.md](../features/sheets-and-checkers.md) and [features/ade-board.md](../features/ade-board.md).

## Shared rows

- OMS-X1: one `.nxs` format spec in nexus-engine; link it, don't fork it.
- OMS-X2: credit omasheet as an idea source in `CREDITS.md` when this repo's first OMS row lands. Done 2026-12-26.
- Agent checker loop (OMS-E6 / OMS-I3 / OMS-T2) is one shared registry; agree it with the Sheprd test rail (SHP-8)
  before building.
