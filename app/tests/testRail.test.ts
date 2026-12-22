/**
 * tests/testRail.test.ts -- unit tests for src/lib/testRail.ts (run with `npm test`): updates, the verdict from the exit
 * status only, and the limits on rows (SHP-8).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { FAILED_SHOWN, OTHERS_SHOWN, railAdd, railNote, railRows, railStart, verdictOf } from "../src/lib/testRail.ts";
import type { RailTest, RunResult } from "../src/ipc.ts";

const result = (over: Partial<RunResult>): RunResult => ({ runner: "local-os", place: "", summary: "", exit_code: 0, timed_out: false, duration_ms: 1, stdout: "", stderr: "", truncated: false, tests: null, error: "", ...over });
const t = (id: number, state: RailTest["state"] = "passed"): RailTest => ({ id, name: `t${id}`, state });

test("updates add tests and replace the state of known ones", () => {
  let r = railStart(1, "pytest", true, true);
  r = railAdd(r, { tests: [t(0), t(1)], passed: 2, failed: 0, skipped: 0, more: false });
  r = railAdd(r, { tests: [t(1, "failed"), t(2, "skipped")], passed: 1, failed: 1, skipped: 1, more: true });
  assert.deepEqual(r.list.map((x) => x.state), ["passed", "failed", "skipped"]);
  assert.deepEqual([r.passed, r.failed, r.skipped, r.more], [1, 1, 1, true]);
  // An id far beyond the list would leave holes; it is ignored.
  assert.equal(railAdd(r, { tests: [t(1e9)], passed: 1, failed: 1, skipped: 1, more: true }).list.length, 3);
});

test("the verdict comes from the exit status, never from the test lines", () => {
  assert.deepEqual(verdictOf(result({})), { ok: true, text: "Passed (exit code 0)" });
  assert.equal(verdictOf(result({ exit_code: 3 })).text, "Failed (exit code 3)");
  assert.equal(verdictOf(result({ exit_code: null })).ok, false);
  assert.equal(verdictOf(result({ timed_out: true })).ok, false);
  assert.equal(verdictOf(result({ error: "no program" })).ok, false);
  assert.equal(verdictOf(result({ tests: { passed: 0, failed: 9, skipped: 0, total: 9, failures: ["x"] } })).ok, true);
});

test("a rail that disagrees with the exit status says which one counts", () => {
  const run = railStart(1, "x", true, true);
  const ok = { ok: true, text: "" }, bad = { ok: false, text: "" };
  assert.equal(railNote(run), "", "nothing while it runs");
  assert.match(railNote({ ...run, verdict: ok }), /No test results/);
  const one = railAdd(run, { tests: [t(0)], passed: 1, failed: 0, skipped: 0, more: false });
  assert.equal(railNote({ ...one, verdict: ok }), "");
  assert.match(railNote({ ...one, verdict: bad }), /did not pass/);
  const fail = railAdd(run, { tests: [t(0, "failed")], passed: 0, failed: 1, skipped: 0, more: false });
  assert.match(railNote({ ...fail, verdict: ok }), /exit code 0/);
  assert.equal(railNote({ ...fail, verdict: bad }), "");
});

test("at most a fixed number of rows, failed first, newest others first", () => {
  const tests = Array.from({ length: 5000 }, (_, i) => t(i, i % 2 ? "failed" : "passed"));
  const rows = railRows(railAdd(railStart(1, "x", true, true), { tests, passed: 2500, failed: 2500, skipped: 0, more: false }));
  assert.equal(rows.failed.length, FAILED_SHOWN);
  assert.equal(rows.others.length, OTHERS_SHOWN);
  assert.equal(rows.others[0]?.id, 4998);
  assert.equal(rows.hidden, 5000 - FAILED_SHOWN - OTHERS_SHOWN);
});
