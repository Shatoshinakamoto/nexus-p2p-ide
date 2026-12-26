/**
 * tests/textBoxes.test.ts -- keeps the rule of UIX-31: a box offers what the IDE already knows.
 *
 * Every plain `<input>` or `<textarea>` in src/components must be listed in tests/fixtures/text-boxes.json with its kind,
 * which says why nothing can be offered. A new plain box fails here until it uses components/pickers.tsx or is listed.
 * Check boxes and radio buttons are choices already and do not count.
 * Update after a review of the new boxes: `UPDATE_TEXT_BOXES=1 npm test` adds them with the kind "TODO", which fails.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const dir = fileURLToPath(new URL("../src/components/", import.meta.url));
const file = fileURLToPath(new URL("fixtures/text-boxes.json", import.meta.url));
/** Reasons why a box may stay plain. */
const KINDS = new Set(["search words", "own words", "a name the person gives", "an address or id from elsewhere", "a secret", "typed on purpose to confirm", "picked by another control", "shown only"]);

/** The plain boxes of all components: "File.tsx: <what names the box>". */
function boxes(): string[] {
  const out: string[] = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".tsx") && n !== "pickers.tsx").sort()) {
    const src = readFileSync(dir + f, "utf8");
    for (const m of src.matchAll(/<(?:input|textarea)\b/g)) {
      const tag = src.slice(m.index, m.index + 700);
      if (/^<input\s[^>]{0,60}type="(?:checkbox|radio)"/.test(tag)) continue;
      const name = /\b(?:aria-label|id)=(?:"([^"]+)"|\{`([^`]+)`\})/.exec(tag);
      out.push(`${f}: ${name?.[1] ?? name?.[2] ?? "no name"}`);
    }
  }
  return out;
}

test("every plain text box has a reason", () => {
  const listed = JSON.parse(readFileSync(file, "utf8")) as Record<string, string>;
  const found = boxes();
  if (process.env.UPDATE_TEXT_BOXES === "1") {
    writeFileSync(file, `${JSON.stringify(Object.fromEntries(found.map((b) => [b, listed[b] ?? "TODO"])), null, 2)}\n`);
    return;
  }
  assert.deepEqual(found.filter((b) => !(b in listed)), [], "new plain boxes: offer choices (components/pickers.tsx) or list them with a kind");
  assert.deepEqual(Object.keys(listed).filter((b) => !found.includes(b)), [], "listed boxes that are gone");
  assert.deepEqual(Object.entries(listed).filter(([, k]) => !KINDS.has(k)), [], "unknown kinds");
});
