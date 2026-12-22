# Network benchmark scoring: IDE side (NBS rows)

Status: **Plan** (2026-12-21). Nothing built yet. The full plan, formulas and owner decisions live in nexus-engine
[`docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md).
This page lists only the rows this repository owns.

Every model posted to the community catalog is benchmarked automatically by opt-in providers on nexus-p2p-network,
in the order it was posted; scores are combined per capability axis, per model type and into one NEXUS Universal
Score, and published scores of other models are imported with citations.

| Id | Task | Builds on |
|---|---|---|
| NBS-29 | Benchmark results block in the IDE community panel: universal score, type and axis scores with provenance badges and citations, comparison to the closest models, "versus base" for fine-tunes, LoRA adapters and quantisations | NBS-25 (engine), CSH-23 |
| NBS-51 | Open (owner ask 2026-12-22: choose a model or peer by a minimum score on a named benchmark, measured on the computer that runs it; engine plan section 8.9). A floor per agent role (planner, coder, reviewer) in settings, and scores in the model picker. The network side exists: request field `requirements.min_score` and tier floors in nexus-p2p-network (NBS-45) | NBS-45 (network), NBS-29 |

## Security notes (planned controls)

CWE-79 (results and citations rendered as text, never raw HTML), CWE-345 (only signed score snapshots are shown).
