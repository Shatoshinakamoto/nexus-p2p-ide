/**
 * tests/benchScores.test.ts -- unit tests for src/lib/benchScores.ts (run with `npm test`): what the person types
 * becomes a minimum score or a refusal, and scores and minimums are said the way they are meant (NBS-51). The last test
 * reads the shell's source: every way to send work to a model has the gate in front of it.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { floorFrom, floorText, isMission, optionText, scoreText, SHOWN, unitOf, withFloor } from "../src/lib/benchScores.ts";
import type { BenchFloor, BenchMeasure, BenchModel } from "../src/ipc.ts";

const t2t: BenchMeasure = { kind: "type", id: "t2t", title: "text to text", unit: "milli" };
const universal: BenchMeasure = { kind: "type", id: "universal", title: "Universal Score", unit: "milli" };
const humaneval: BenchMeasure = { kind: "benchmark", id: "humaneval-plus", title: "HumanEval+", unit: "fraction" };
const elo: BenchMeasure = { kind: "benchmark", id: "arena", title: "Arena", unit: "elo" };
const all = [t2t, universal, humaneval, elo];
const view = (over: Partial<BenchModel>): BenchModel => ({ model: "m", matched: "name", entry: "e", name: "M", types: [], universal: null, imported_milli: 0, measured: [], refused: {}, gateway: {}, ...over });

test("a typed number becomes the minimum the core expects", () => {
  assert.deepEqual(floorFrom(t2t, "600", false), { type: "t2t", min: 600, view: "all" });
  assert.deepEqual(floorFrom(universal, "0", true), { type: "universal", min: 0, view: "network" });
  // Percent on the screen, a share in the file; 58.2 must not become 0.5820000000000001.
  assert.deepEqual(floorFrom(humaneval, "58.2", false), { benchmark: "humaneval-plus", min: 0.582 });
  assert.deepEqual(floorFrom(humaneval, "100", true), { benchmark: "humaneval-plus", min: 1 });
  assert.deepEqual(floorFrom(elo, "1200.5", false), { benchmark: "arena", min: 1200.5 });
});

test("anything else is refused with a reason, never rounded or guessed", () => {
  for (const bad of ["", " ", "abc", "-1", "1001", "600.5", "Infinity", "NaN"]) assert.equal(typeof floorFrom(t2t, bad, false), "string", `type ${bad}`);
  for (const bad of ["", "abc", "-0.1", "100.1", "Infinity"]) assert.equal(typeof floorFrom(humaneval, bad, false), "string", `share ${bad}`);
  for (const bad of ["", "-1", "1e999"]) assert.equal(typeof floorFrom(elo, bad, false), "string", `elo ${bad}`);
});

test("a second minimum on the same benchmark or type replaces the first", () => {
  const list: BenchFloor[] = [{ type: "t2t", min: 1, view: "all" }, { benchmark: "t2t", min: 0.5 }];
  assert.deepEqual(withFloor(list, { type: "t2t", min: 2, view: "network" }), [{ benchmark: "t2t", min: 0.5 }, { type: "t2t", min: 2, view: "network" }]);
  assert.equal(withFloor(list, { type: "universal", min: 2, view: "all" }).length, 3);
});

test("minimums are said with their unit, also when the file no longer names the benchmark", () => {
  assert.equal(floorText({ type: "t2t", min: 600, view: "all" }, all), "text to text score at least 600 of 1000");
  assert.equal(floorText({ type: "universal", min: 500, view: "network" }, []), "Universal Score at least 500 of 1000, published results don't count");
  assert.equal(floorText({ benchmark: "humaneval-plus", min: 0.582 }, all), "HumanEval+ at least 58.2 %");
  assert.equal(floorText({ benchmark: "arena", min: 1200 }, all), "Arena at least 1200 elo");
  assert.equal(floorText({ benchmark: "gone", min: 0.5 }, all), "gone at least 0.5");
  assert.deepEqual([unitOf(t2t).max, unitOf(humaneval).max, unitOf(elo).max], [1000, 100, undefined]);
  assert.deepEqual([isMission("chat"), isMission("agent"), isMission("autopilot"), isMission("improve")], [false, false, true, true]);
});

test("a published result is always said to be one, and long lists are cut", () => {
  assert.equal(scoreText(view({})), "");
  const type = { signature: "t2t", title: "text to text", score: 412, provisional: true };
  assert.equal(scoreText(view({ types: [type], imported_milli: 1000 })), "text to text 412 of 1000 (few benchmarks) · published by others, not measured");
  assert.equal(scoreText(view({ types: [{ ...type, provisional: false }], imported_milli: 250 })), "text to text 412 of 1000 · 25 % published by others");
  // Rounding must never make a published share disappear.
  assert.match(scoreText(view({ types: [type], imported_milli: 3 })), /less than 1 % published by others/);
  assert.match(scoreText(view({ types: [type], imported_milli: 997 })), /99 % published by others/);
  const row = (i: number) => ({ benchmark: `b${i}`, title: `B${i}`, shown: `${i} %`, hosts: 1, items: 9, newest: "" });
  assert.equal(scoreText(view({ measured: [1, 2, 3, 4, 5].map(row) })), `on this kind of computer: B1 1 %, B2 2 %, B3 3 % and ${5 - SHOWN} more`);
});

test("a model below a minimum is marked for that kind of work only", () => {
  const v = view({ refused: { agent: ["too low"] } });
  assert.equal(optionText("m", v, "agent"), "m (below your minimum)");
  assert.equal(optionText("m", v, "chat"), "m");
  assert.equal(optionText("m", undefined, "agent"), "m");
});

test("the shell sends work to a model in three places, each behind the gate", () => {
  // The rules are tested in core/tests/bench_scores.rs; the shell that calls them has no test program of its own. A send
  // added without the gate, or a gate lost in a merge, would let every model work (CWE-636).
  const dir = new URL("../src-tauri/src/", import.meta.url);
  const files = readdirSync(dir).filter((f) => f.endsWith(".rs")).map((f) => [f, readFileSync(new URL(f, dir), "utf8")] as const);
  for (const [file, gate, send] of [
    ["net.rs", "let client = crate::bench::admit(&app, Role::Chat, &model, client)?;", ".chat_stream("],
    ["agent.rs", "let client = match crate::bench::admit(&app2, Role::Agent, &model, client) {", "client.agent_step("],
    ["missions.rs", "let client = crate::bench::admit(&app, role, &model, client)?;", 'client.api("POST", "/v1/missions",'],
  ]) {
    const found = files.flatMap(([name, text]) => Array.from({ length: text.split(send).length - 1 }, () => name));
    assert.deepEqual(found, [file], `${send} is called once, in ${file}`);
    const text = files.find(([name]) => name === file)![1];
    const at = text.indexOf(gate);
    assert.ok(at > 0 && at < text.indexOf(send), `${file}: the gate stands before ${send}`);
  }
});
