/**
 * tests/markdown.test.ts -- unit tests for src/lib/markdown.ts (run with `npm test`): what a page is made of, that
 * markup stays text, and that hostile input ends quickly (CWE-79, CWE-400, CWE-1333).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { inline, markdown, MAX_BLOCKS, MAX_ROWS } from "../src/lib/markdown.ts";

const kinds = (s: string) => markdown(s).blocks.map((b) => b.t);

test("the blocks of a page", () => {
  assert.deepEqual(kinds("# T\n\ntext\nmore\n\n- a\n- b\n\n> q\n\n```\ncode\n```\n\n| a | b |\n| - | - |\n| 1 | 2 |\n\n---\n"), ["heading", "para", "list", "quote", "code", "table", "rule"]);
  assert.deepEqual(kinds("<!-- a\ncomment -->\ntext"), ["para"]);
  assert.deepEqual(kinds("a | b"), ["para"]);
});

test("a table keeps escaped pipes and reads the core's escapes", () => {
  const t = markdown("| a |\n| - |\n| x \\| &lt;b> &amp;amp; |").blocks[0];
  assert.ok(t.t === "table");
  assert.deepEqual(t.rows, [[[{ t: "text", text: "x | <b> &amp;" }]]]);
});

test("nested list items keep their depth and their second line", () => {
  const l = markdown("1. a\n   b\n  - c").blocks[0];
  assert.ok(l.t === "list" && l.ordered);
  assert.deepEqual(l.items, [{ depth: 0, text: [{ t: "text", text: "a b" }] }, { depth: 1, text: [{ t: "text", text: "c" }] }]);
});

test("marks inside a line", () => {
  assert.deepEqual(inline("a **b *c*** `*d*` [e](https://x.test) \\*f"), [
    { t: "text", text: "a " }, { t: "bold", inner: [{ t: "text", text: "b *c" }] }, { t: "text", text: "* " }, { t: "code", text: "*d*" },
    { t: "text", text: " " }, { t: "link", text: "e", to: "https://x.test" }, { t: "text", text: " *f" },
  ]);
  assert.deepEqual(inline("2 * 3 * 4"), [{ t: "text", text: "2 * 3 * 4" }]);
  assert.deepEqual(inline("<img src=x onerror=alert(1)>"), [{ t: "text", text: "<img src=x onerror=alert(1)>" }]);
});

test("hostile pages end quickly and are cut", () => {
  const began = Date.now();
  for (const s of ["*".repeat(50_000), "[".repeat(50_000), "`".repeat(50_001), "[a](".repeat(12_000), "| ".repeat(50_000), "> ".repeat(50_000), " ".repeat(50_000) + "x", "**a ".repeat(12_000)]) markdown(s);
  assert.ok(Date.now() - began < 5_000, `${Date.now() - began} ms`);
  const long = markdown("a\n\n".repeat(MAX_BLOCKS + 5));
  assert.ok(long.cut && long.blocks.length === MAX_BLOCKS);
  const table = markdown(`| a |\n| - |\n${"| 1 |\n".repeat(MAX_ROWS + 5)}`).blocks;
  assert.ok(table.length === 1 && table[0].t === "table" && table[0].rows.length === MAX_ROWS);
});
