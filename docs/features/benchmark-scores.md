# Benchmark scores and minimum scores (NBS-51)

Plan: [roadmap/NETWORK-BENCHMARK-SCORING.md](../roadmap/NETWORK-BENCHMARK-SCORING.md) row NBS-51. Code:
`core/src/bench_scores.rs`, `core/src/client.rs`, `app/src-tauri/src/bench.rs`, `app/src/components/ModelScores.tsx`,
`app/src/components/BenchScoresPanel.tsx`, `app/src/lib/benchScores.ts`.

## 1. Overview

NEXUS Engine measures models with public benchmarks (GSM8K, HumanEval+, BFCL ...) and can write the results into two
files. The IDE reads them and does two things:

* **The model lists show what is known about a model**: its score, how much of it was only published by others, and what
  the model reached on this kind of computer.
* **You can set a minimum score per kind of work**: chat, agent work, Autopilot, Auto Improve. A model that is below it,
  or that nobody measured, then gets nothing from you.

Everything is optional and off until you choose a file or set a minimum. The IDE never fetches scores itself.

![The Benchmark scores panel](../images/benchmark-scores.png)

## 2. How it works

| File | Made with | Holds |
|---|---|---|
| Scores (`nexus-bench-scores-v1`) | `nexus-bench export` | one score from 0 to 1000 per type of model (text to text, ...) and the Universal Score; also results published elsewhere, with their share |
| Results per kind of computer (`nexus-bench-hardware-v1`) | `nexus-bench host export` | single benchmarks per class of computer (`gpu-24g`, `cpu-avx2-32g` ...), only signed results that were measured on such a computer |

```mermaid
flowchart LR
  S[Scores file] --> B[bench_scores.rs]
  H[Results per kind of computer, and this computer's class] --> B
  M[Minimum scores per kind of work] --> B
  B -->|scores, warnings| L[Model lists in Agent chat and Missions]
  U[Send, or start a mission] --> G{admit: good enough?}
  B --> G
  G -->|yes| W[Model works]
  G -->|no, or nobody can tell| X[Nothing is sent; the reason is shown]
```

**Kinds of work.** Chat means Tools off, agent work means Tools on. Autopilot and Auto Improve are checked when the
mission starts.

**A minimum** has one of two shapes, the same as in the P2P-AI gateway, 9Router and TandemForge:

| Shape | Example | Meaning |
|---|---|---|
| on one benchmark | `{"benchmark": "humaneval-plus", "min": 0.6}` | at least 60 % on the computer that runs the model |
| on a score | `{"type": "t2t", "min": 600, "view": "all"}` | at least 600 of 1000. With `"view": "network"` published results don't count |

**Who checks a minimum on one benchmark** depends on where the model runs, because a result belongs to a computer:

| The model runs | Checked by |
|---|---|
| on this computer: NEXUS Engine, TandemForge, or a model server you added as `127.0.0.1` | the IDE, with the results for this computer's class |
| behind a P2P-AI gateway | the gateway, for each of its computers (`requirements.min_score`). The IDE first asks whether the gateway knows that field, with a request that holds nothing of yours |
| anywhere else | nobody can, so nothing is sent |

**Which entry belongs to a model.** The one you picked, else the one with the same name. Names are compared without the
publisher (`Qwen/`), without `:latest`, in lower case and with `-` for every other sign. Nothing is guessed from similar
names, and a name that two entries share belongs to neither.

| Command (shell) | What it does |
|---|---|
| `bench_status` | both files, this computer's class, what a minimum can be set on, the minimums |
| `bench_models` | what is known about each model of a list, and why one may not do a kind of work |
| `bench_pick_file`, `bench_clear_file` | choose a file in the system's file window, or forget it |
| `bench_set_class`, `bench_set_floors`, `bench_set_pick` | save the class, the minimums of one kind of work, an entry picked by hand |
| `bench_search` | up to 20 entries whose name holds all given words |
| `bench_reset` | forget every benchmark setting |

Settings are kept in [`bench-scores.json`](../configuration/bench-scores.md).

## 3. How it is secure

Trust boundaries: the two files (local, unsigned, chosen by you), the webview, and the gateway's answers.

| Threat | Control | Reference |
|---|---|---|
| A weak or unknown model gets your files although you set a minimum | `BenchStore::admit` runs in Rust before every chat message, agent turn and mission start, whatever the window shows. A missing or damaged file, an unknown model, a missing result, an unset class and damaged settings all count as "not good enough" | CWE-636, CWE-602, NIST SC-24 |
| A server ignores the minimum | A minimum is handed only to a gateway that answered the question with one exact sentence. The question holds a single dot, nothing of the conversation | CWE-636, CWE-200 |
| Switching gateways between check and send | The check uses the address and kind of the very connection that sends | CWE-367 |
| A published claim is taken for a measurement | The published share is always shown. "Published results don't count" refuses a score that has any | CWE-345 |
| Results of this computer are shown for a remote model | They are shown only when the model runs on this computer | CWE-345 |
| A damaged or hostile file | Exact format name, known fields only, types and ranges; one bad entry refuses the whole file; 32 MiB, 200,000 models | CWE-20, CWE-400, CWE-770 |
| A path that leads elsewhere | The path comes from the system's file window, never from the page; links and special files are refused | CWE-59, CWE-73 |
| Markup in a model name | Shown as React text only; ui-smoke feeds an `<img onerror>` name | CWE-79 |
| Paths, prompts or gateway text in messages and logs | Fixed sentences; the audit log gets only "changed" and "refused" | CWE-209, CWE-117, CWE-532, NIST AU-3 |

Whoever can write the two files decides which models pass, so keep them where only you can write (NIST AC-6). The
signatures are on the records that `nexus-bench` reads and checks before it writes the files. No formal compliance is
claimed; that needs an assessment.

## 4. How to use it

1. Make the files with NEXUS Engine (`records/` holds signed benchmark records):

   ```bash
   nexus-bench export records/ --out scores.json
   nexus-bench host export records/ --out hardware.json
   ```

2. **Gateways > Benchmark scores**: choose both files and say what kind of computer this is. The field offers the classes
   that the file holds.
3. The model lists of Agent chat and Missions now show a line for the chosen model, for example
   "text to text 412 of 1000 (few benchmarks) · published by others, not measured".
4. Set a minimum: choose the kind of work, the benchmark or score, and the number, then **Add minimum**. Up to four for
   each kind of work; all of them must be met.
5. If a model says "No benchmark entry", press **List this gateway's models**, choose it, search for words of its name
   and press **Use**.

A model below the minimum stays in the list as "(below your minimum)", with the reason under it. If you send anyway,
the chat says why nothing was sent.

![A model below the minimum in Agent chat](../images/benchmark-minimum.png)

Prefer a minimum on one benchmark that is close to the work (coding, tool use) over a score. A score made from few
benchmarks says little: in our own test files the 0.5B model of a family has 92 from five benchmarks and the 1.5B model
720 from a single one. Such scores are marked "few benchmarks".

## 5. Dependencies

No new package: serde, serde_json, ureq, tauri and React, which are used already. So no new CVE lookup was needed.

## 6. Limitations & known risks

* **A mission is checked when it starts.** The gateway chooses the computer that runs it, and has no benchmark check for
  missions, so only a score (0 to 1000) can be a minimum there. Resuming a mission does not check again.
* **Tasks sent to another agent** (Agent workspace, "Send to agent") name no model, so no minimum applies.
* **The VS Code extension** has its own code for gateways and does not follow minimums yet.
* NEXUS Engine and TandemForge count as "this computer", also if you set them up to pass requests on to another one.
* A published score belongs to the original model. The copy on a computer is often compressed (Q4, Q5) and can be worse.
* A gateway checks one benchmark per request, so with two benchmark minimums for one kind of work it refuses every model.
* With a benchmark minimum, a model server you added as `127.0.0.1` is asked for one extra word before each message.
* The class of this computer is what you say it is, and a benchmark is a hint about other work, not a guarantee.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| "No benchmark entry for this model" | The names differ: pick the entry by hand (step 5) |
| "Two benchmark entries have this name" | Pick the right one by hand |
| "... has no result for it on gpu-24g" | Measure the model on such a computer (`nexus-bench`, or `p2pbench own` in nexus-p2p-network), or check the class |
| "this computer's hardware class is not set" | Gateways, Benchmark scores, **This computer is** |
| "this gateway can't check a benchmark minimum" | The gateway is older or not a P2P-AI gateway. Use a score as minimum, or another gateway |
| "this gateway has minimum benchmark scores switched off" | Its operator has to switch them on (`GATEWAY_BENCH_HOSTS`) |
| "no computer behind this gateway shows a good enough benchmark result" | Lower the minimum, choose another model, or wait for a computer with a better result |
| "the benchmark file is not in the expected NEXUS format" | The two files were swapped, or a newer NEXUS Engine wrote another format |
| "the saved benchmark settings are damaged" | Gateways, Benchmark scores, **Reset benchmark settings**. Until then nothing is sent |

## 8. Test evidence

All runs of 2026-12-22 were made on the tree that is on main:

| What | Run |
|---|---|
| Core: format, clippy, 595 tests passed (7 more need a real server or model and are marked as such) | [2026-12-22_181426Z_core_f0afe60](../../HistoryTest/runs/2026-12-22_181426Z_core_f0afe60/RUN.md) |
| Desktop shell: format and clippy without a warning | [2026-12-22_181427Z_shell_f0afe60](../../HistoryTest/runs/2026-12-22_181427Z_shell_f0afe60/RUN.md) |
| Window: 30 unit tests, type check, build, 290 checks in the built window, the two pictures of the guide | [2026-12-22_181445Z_ui_f0afe60](../../HistoryTest/runs/2026-12-22_181445Z_ui_f0afe60/RUN.md) |
| Two real gateways, a real node and a real model with a really measured score: accepted at a minimum it meets, refused at a higher one and where the gateway can't check | [2026-12-22_181446Z_core_f0afe60](../../HistoryTest/runs/2026-12-22_181446Z_core_f0afe60/RUN.md) |
| Ten safety checks taken out one at a time: a test noticed each of them | [2026-12-22_181447Z_core_f0afe60](../../HistoryTest/runs/2026-12-22_181447Z_core_f0afe60/RUN.md) |
| npm audit gate and cargo audit (no known vulnerability), census, website checks | [2026-12-22_181849Z_security-scan_f440241](../../HistoryTest/runs/2026-12-22_181849Z_security-scan_f440241/RUN.md) |
