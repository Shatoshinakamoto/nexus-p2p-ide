/** Tests of src/lib/communityScores.ts: each line says whose number it is (CSH-33, CWE-345). */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { ItemScores } from "../src/ipc.ts";
import { difference, scoreLines } from "../src/lib/communityScores.ts";

const none: ItemScores = { state: "none", benchmarks: null, replays: null, votes: [] };

test("benchmark scores name the file, the published share and the base", () => {
  const l = scoreLines({
    ...none, state: "benchmarks",
    benchmarks: {
      name: "Tuned", universal: 640, universal_network: 610, imported_milli: 250, created_at: "2026-12-26T00:00:00Z",
      types: [{ title: "text to text", score: 640, provisional: true, versus_base: 40 }],
      base: { name: "Base", universal: 600 }, nearest: [{ name: "A", universal: 630 }, { name: "B", universal: null }],
    },
  }, "lora");
  assert.deepEqual(l, [
    "Universal Score 640 of 1000, 610 from the network's own runs",
    "text to text: 640 of 1000 (few benchmarks yet), +40 against Base, the base its publisher names",
    "Closest models: A (630), B",
    "From your scores file of 2026-12-26, not measured by this app. 25 % of the results were published elsewhere.",
  ]);
});

test("replays and votes are the gateway's count", () => {
  const r = scoreLines({ ...none, state: "replays", replays: { percent: 81, ok: 9, fail: 1, reporters: 3, warning: true } }, "nxdb-pack");
  assert.match(r[0], /81 %: 9 worked, 1 failed/);
  assert.match(r[1], /^Warning/);
  assert.match(r[2], /active gateway/);
  const v = scoreLines({ ...none, state: "votes", votes: [{ with: null, works: 5, broken: 1 }, { with: "qwen", works: 2, broken: 0 }] }, "skill");
  assert.deepEqual(v.slice(0, 2), ["Works: 5 yes, 1 no", "Works with qwen: 2 yes, 0 no"]);
});

test("no score is said for what it is", () => {
  assert.match(scoreLines({ ...none, state: "no_file" }, "model")[0], /choose a scores file/);
  assert.match(scoreLines({ ...none, state: "bad_file" }, "model")[0], /can't be used/);
  for (const [kind, want] of [["lora", /no entry/], ["embodied-pack", /replay/], ["skill", /voted/]] as const) assert.match(scoreLines(none, kind)[0], want);
  assert.deepEqual([difference(0), difference(3), difference(-3)], ["the same", "+3", "-3"]);
});
