/**
 * tests/easy.test.ts -- unit tests for src/lib/easy.ts (UIX-31): choices with hostile and huge lists, number fields, the
 * short activity bar, and the search over views and goals.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { filterChoices, findPlaces, folderOf, GOALS, inBar, MAX_CHOICES, OPT_IN, pickInto, readBar, stepNumber, wholeIn, type ViewId } from "../src/lib/easy.ts";

const VIEWS: { id: ViewId; label: string }[] = [
  { id: "explorer", label: "Explorer" }, { id: "search", label: "Search" }, { id: "run", label: "Run and test" }, { id: "codexbox", label: "Codex sandbox (opt-in)" },
];

test("choices are capped, unique and matched as plain text", () => {
  const huge = Array.from({ length: 5000 }, (_, i) => ({ value: `m${i}` }));
  assert.equal(filterChoices(huge, "").length, MAX_CHOICES);
  assert.deepEqual(filterChoices([{ value: "a" }, { value: "a" }, { value: "b", note: "x" }], "").map((c) => c.value), ["a", "b"]);
  // A pattern that would be slow or match everything is just text here.
  assert.deepEqual(filterChoices([{ value: "aaaaaaaaaaaaaaaa" }], "(a+)+$"), []);
  assert.deepEqual(filterChoices([{ value: "__proto__" }], "proto").map((c) => c.value), ["__proto__"]);
});

test("a pick in a comma list replaces only the entry being typed", () => {
  assert.equal(pickInto("llama3, qw", "qwen3", true), "llama3, qwen3");
  assert.equal(pickInto("llama3, qw", "qwen3", false), "llama3, qw, qwen3");
  assert.equal(pickInto("llama3", "llama3", false), "llama3");
});

test("numbers step inside their limits and count only when they are whole and allowed", () => {
  assert.equal(stepNumber("120", 1, { min: 10, max: 300, step: 30 }), "150");
  assert.equal(stepNumber("290", 1, { min: 10, max: 300, step: 30 }), "300");
  assert.equal(stepNumber("", 1, { min: 10 }), "10");
  assert.equal(wholeIn("120", 10, 300), 120);
  for (const bad of ["", "9", "301", "1e2", "-20", "12.5", "٣٠", "99999999999"]) assert.equal(wholeIn(bad, 10, 300), null, bad);
});

test("the folder whose entries a path needs", () => {
  assert.deepEqual(["", "li", "src/", "src/li", "a/b/c"].map(folderOf), ["", "", "src", "src", "a/b"]);
});

test("the short bar leaves out only opt-in views that are neither open nor in use", () => {
  assert.equal(readBar("all"), "all");
  for (const raw of [null, "", "ALL", "[object Object]"]) assert.equal(readBar(raw), "simple");
  for (const id of OPT_IN) {
    assert.equal(inBar(id, "simple", "explorer"), false);
    assert.equal(inBar(id, "simple", id), true);
    assert.equal(inBar(id, "simple", "explorer", [id]), true);
    assert.equal(inBar(id, "all", "explorer"), true);
  }
  assert.equal(inBar("missions", "simple", "explorer"), true);
});

test("the search finds hidden views and goals by the words people use", () => {
  assert.equal(findPlaces(VIEWS, "").length, VIEWS.length + GOALS.length);
  assert.equal(findPlaces(VIEWS, "sea")[0]?.view, "search");
  assert.ok(findPlaces(VIEWS, "sandbox codex").some((f) => f.view === "codexbox"));
  assert.ok(findPlaces(VIEWS, "commit").some((f) => f.view === "scm"));
  assert.deepEqual(findPlaces(VIEWS, "zzz"), []);
});
