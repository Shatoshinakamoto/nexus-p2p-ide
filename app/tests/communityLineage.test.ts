/** Tests of src/lib/communityLineage.ts: each line says who signed it and what was not checked (DST-11, CWE-345). */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { Lineage } from "../src/ipc.ts";
import { lineageLines, points } from "../src/lib/communityLineage.ts";

const lesson: Lineage["lessons"][number] = {
  signer: "ab".repeat(32), by_publisher: true, created_at: "2026-12-26T10:00:00Z",
  plan: { teacher: "Big", student: "Small", axis: "math", gain_micro: 125000, items: 400, network: true, generation: 2 },
  loss_before_micro: 841800, loss_after_micro: 722600,
  answers: { n: 100, before: 40, after: 52, verdict: "no_clear_difference" },
  agree: 2, disagree: 0,
  effects: [{ signer: "cd".repeat(32), axis: "math", change: "better", items: 200, taught: true }],
};

test("a lesson names the models, the proof, the checks and the key", () => {
  assert.deepEqual(lineageLines({ state: "found", lessons: [lesson] }), [[
    "Big taught Small: math. The teacher was 12.5 points of 100 better on 400 benchmark questions, confirmed by a second machine.",
    "The teacher had learned from another model itself (generation 2).",
    "Right answers in the lesson's own test: 40 before, 52 after, of 100, no clear difference.",
    "Loss on held-out text: 0.842 before, 0.723 after.",
    "Benchmarks with the adapter, math (what it was taught): better on 200 questions, signed by cdcdcdcdcdcdcdcd…",
    "2 other key(s) measured the lesson again and agree.",
    "Signed on 2026-12-26 by abababababababab…, the key that published this package.",
  ]]);
});

test("what is missing or doubtful is said", () => {
  const [l] = lineageLines({ state: "found", lessons: [{ ...lesson, by_publisher: false, plan: null, answers: null, agree: 0, disagree: 1, effects: [] }] });
  assert.match(l[0], /not on this gateway/);
  assert.match(l[1], /^Warning: the lesson checked no answers/);
  assert.match(l[3], /^Warning: 1 other key\(s\).*could not confirm/);
  assert.equal(l[4], "Nobody else has measured the lesson again.");
  assert.match(l[5], /, not the key that published this package\.$/);
});

test("no record is said for what it is", () => {
  for (const [state, want] of [["none", /No training record/], ["no_board", /keeps no training records/], ["not_one_file", /more than one/]] as const) {
    assert.match(lineageLines({ state, lessons: [] })[0][0], want);
  }
  assert.deepEqual([points(300000), points(0), points(-15000)], ["30", "0", "-1.5"]);
});
