# Network benchmark scoring: IDE side (NBS rows)

Status: **NBS-51 built** (2026-12-22), NBS-29 open. The full plan, formulas and owner decisions live in nexus-engine
[`docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md).
This page lists only the rows this repository owns.

Every model posted to the community catalog is benchmarked automatically by opt-in providers on nexus-p2p-network,
in the order it was posted; scores are combined per capability axis, per model type and into one NEXUS Universal
Score, and published scores of other models are imported with citations.

| Id | Task | Builds on |
|---|---|---|
| NBS-29 | **Done 2026-12-26** as row CSH-33 of the community hub ([features/community-panel.md](../features/community-panel.md)). Not in it: single citations (the scores file holds the published share only) and axis scores. Benchmark results block in the IDE community panel: universal score, type and axis scores with provenance badges and citations, comparison to the closest models, "versus base" for fine-tunes, LoRA adapters and quantisations | NBS-25 (engine), CSH-23 |
| NBS-51 | **Done 2026-12-22.** Benchmark scores in the model lists, and minimum scores per kind of work the IDE does (chat, agent work, Autopilot, Auto Improve; it has no planner, coder or reviewer roles), on a score or on one benchmark on the computer that runs the model ([features/benchmark-scores.md](../features/benchmark-scores.md)). Open, outside this row: tasks sent to another agent (A2A), the VS Code extension, a check when a mission is resumed, and one try in the packaged Windows app (file window and panel) | NBS-45 (network), NBS-55 (engine) |

## Security notes (planned controls)

CWE-79 (results and citations rendered as text, never raw HTML), CWE-345 (only signed score snapshots are shown).
