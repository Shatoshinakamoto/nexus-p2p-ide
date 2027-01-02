# Follow-ups from the video references (this repo)

Found on 2027-01-02. Full plan: nexus-engine [native tools plan, section 13](https://github.com/Shatoshinakamoto/nexus-engine/pull/639).

`core/src/workflow_kv_hints.rs` is declared in `core/src/lib.rs` and nothing calls it.

| Row | What | Done when |
|---|---|---|
| VID-3 (IDE part) | Wire the hints into the request the IDE sends, or remove the module | A test shows the hint in a real request, or the module is gone |
| VID-10 (IDE part) | "Question me about this plan first" and a merge-risk note on a diff, shared with the engine's Develop tab | A person runs both from the IDE |

## Build steps

1. Find the place where the IDE builds an agent request and decide which hint, if any, the runtime reads.
2. If none reads it, delete the module and its declaration.
3. For `VID-10`, reuse the engine's implementation once it exists; do not write a second one.
4. Add tests, record the run in `HistoryTest/` if the repo keeps one, and update the changelog.
