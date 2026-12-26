# `bench-scores.json` - benchmark files and minimum scores

- **What:** which benchmark files the IDE reads, this computer's class, minimum scores per kind of work and entries
  picked by hand ([features/benchmark-scores.md](../features/benchmark-scores.md)).
- **Where:** the app's data folder ([files/app-data.md](../files/app-data.md)). Read and written only by
  `core/src/bench_scores.rs`; the webview cannot name a path.
- **Format:** JSON, at most 1 MiB, unknown keys refused. Written with an atomic replace, 0600 on Unix.
- **Added:** 2026-12-22, NBS-51 (the project owner asked for minimum benchmark scores when choosing a model).
- **How to change it:** Gateways > **Benchmark scores**. It is read again before every message, agent turn and mission
  start, so there is nothing to reload. The two benchmark files are read again when their size or time changes.

| Key | Type | Default | Allowed values | Required | Description |
|---|---|---|---|---|---|
| `scores_file` | string | not set | absolute path of a plain file, at most 32 MiB | no | A `nexus-bench-scores-v1` file (`nexus-bench export`) |
| `hardware_file` | string | not set | same | no | A `nexus-bench-hardware-v1` file (`nexus-bench host export`) |
| `hardware_class` | string | not set | lower-case letters, digits and `-`, 1 to 48 characters | no | This computer's class as the hardware file spells it |
| `picks` | object | `{}` | up to 2,000 pairs: a model's name as the gateway lists it, and an entry of a benchmark file (at most 200 characters) | no | Entries picked by hand |
| `floors` | object | `{}` | keys `chat`, `agent`, `autopilot`, `improve`; each a list of up to 4 minimums, one per benchmark or type | no | The minimum scores |
| `floors.*[].benchmark` + `min` | string + number | none | benchmark id of up to 64 characters; `min` 0 to 1,000,000 in the benchmark's own unit (0.6 = 60 %) | one of the two shapes | Not allowed for `autopilot` and `improve` |
| `floors.*[].type` + `min` + `view` | string + whole number + string | `view`: `all` | `universal` or a type such as `t2t`; `min` 0 to 1000; `view` `all` or `network` | one of the two shapes | `network`: published results don't count |

**Order.** There is no environment variable and no second file; this one is the only source.

**Security impact**

| Key | Risk | Recommended |
|---|---|---|
| `scores_file`, `hardware_file` | Whoever can write these files decides which models pass (NIST AC-6). They have no signature of their own | a folder only you can write |
| `hardware_class` | A wrong class compares with other computers | the class NEXUS Engine reports for this computer |
| `picks` | A wrong pick lends one model the score of another (CWE-345) | pick only the same model and the same quantisation |
| `floors` | An empty list lets every model work | a benchmark close to the work, for `agent` at least |

A file that is damaged or was edited into something the IDE does not understand is an error and never "no minimum": every
message, agent turn and mission start is then refused until you press **Reset benchmark settings** (CWE-636, NIST
SC-24). The file holds no secret.

Example (placeholder values):

```json
{
  "scores_file": "/home/me/nexus/scores.json",
  "hardware_file": "/home/me/nexus/hardware.json",
  "hardware_class": "gpu-24g",
  "picks": { "coder:14b": "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi" },
  "floors": {
    "agent": [
      { "benchmark": "humaneval-plus", "min": 0.6 },
      { "type": "t2t", "min": 500, "view": "all" }
    ],
    "autopilot": [{ "type": "t2t", "min": 600, "view": "network" }]
  }
}
```
