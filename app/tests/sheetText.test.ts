/**
 * tests/sheetText.test.ts -- unit tests for src/lib/sheetText.ts (run with `npm test`). The sheets are the core's own
 * answers (tests/fixtures/sheets.json, kept true by core test sheet_fixture).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { SheetBook } from "../src/ipc.ts";
import { cellSpans, editorColumn, oneEdit, sideOf, valueHints, wordEnd } from "../src/lib/sheetText.ts";

const books: { text: string; book: SheetBook }[] = JSON.parse(readFileSync(new URL("./fixtures/sheets.json", import.meta.url), "utf8")).books;

test("a column counted in UTF-8 bytes becomes the editor's column", () => {
  // µ is 2 bytes, the emoji 4 bytes and 2 UTF-16 units.
  assert.equal(editorColumn("abc", 3), 3);
  assert.equal(editorColumn("5µs + x", 8), 7);
  assert.equal(editorColumn("😀x", 5), 3);
  assert.equal(editorColumn("ab", 99), 3);
});

test("a squiggle covers one word, or one sign, and never nothing", () => {
  assert.equal(wordEnd("a = 5ms + b", 5), 8);
  assert.equal(wordEnd("a = b", 3), 4);
  assert.equal(wordEnd("ab", 3), 4);
});

test("cells of a row, with an escaped pipe inside one", () => {
  const line = "| a \\| b | c |";
  assert.deepEqual(cellSpans(line).map(([a, b]) => line.slice(a, b).trim()), ["a \\| b", "c"]);
  assert.deepEqual(cellSpans("no table"), []);
});

test("hints stand behind calculated cells only, and only on visible lines", () => {
  const { text, book } = books[0];
  const lines = text.split("\n");
  const all = valueHints(book, lines, 1, lines.length);
  assert.deepEqual(all.map((h) => h.text.trim()), ["16 tok/s", "false", "25.6 tok/s", "true"]);
  for (const h of all) assert.equal(lines[h.line - 1][h.column - 2], "*");
  assert.deepEqual(valueHints(book, lines, 1, 5), []);
  // A constant that is a sum says its value; one that is a plain number does not repeat it.
  const c = (formula: string, value: string) => ({ ...book, sheets: [], consts: [{ name: "A", line: 1, formula, value, reads: [] }] });
  assert.equal(valueHints(c("1s + 1s", "2 s"), ["const A = 1s + 1s"], 1, 1)[0].text, " = 2 s");
  assert.deepEqual(valueHints(c("2s", "2 s"), ["const A = 2s"], 1, 1), []);
});

test("the edit between two texts is the smallest one", () => {
  const apply = (a: string, b: string) => { const e = oneEdit(a, b)!; return a.slice(0, e.start) + e.text + a.slice(e.end); };
  assert.equal(oneEdit("same", "same"), null);
  for (const [a, b] of [["| 16 |", "| 8 |"], ["aaa", "aa"], ["aa", "aaa"], ["", "x"], ["x", ""], [books[0].text, books[1].text]]) assert.equal(apply(a, b), b);
  assert.deepEqual(oneEdit("| 16 | z", "| 8 | z"), { start: 2, end: 4, text: "8" });
});

test("which files have a grid or a preview", () => {
  assert.equal(sideOf("a/Runs.NXS"), "grid");
  assert.equal(sideOf("README.md"), "preview");
  assert.equal(sideOf("report.md.in"), "preview");
  assert.equal(sideOf("main.rs"), null);
  assert.equal(sideOf("x.in"), null);
});
