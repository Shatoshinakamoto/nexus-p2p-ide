/**
 * sheetText.ts -- small pure helpers for sheets and checked files (roadmap OMS-I1, OMS-I2).
 *
 * Purpose: turns the places and values of the Rust core into what the editor needs. No React and no Monaco, so
 * node --test can check them. Trust boundary: names and values come from files (untrusted); they are only measured and
 * cut here, and the callers show them as text (CWE-79).
 */
import type { SheetBook } from "../ipc.ts";

/** What the editor can show beside a file: a sheet as a grid, a Markdown page (or its `.in` template) as a page. */
export function sideOf(rel: string): "grid" | "preview" | null {
  const name = rel.toLowerCase();
  if (name.endsWith(".nxs")) return "grid";
  return /\.(?:md|markdown)(?:\.in)?$/.test(name) ? "preview" : null;
}

/** The editor's column (UTF-16, from 1) of a column counted in UTF-8 bytes from 1, as the Rust checkers count. */
export function editorColumn(line: string, byteColumn: number): number {
  let bytes = 0, units = 0;
  for (const ch of line) {
    if (bytes >= byteColumn - 1) break;
    const c = ch.codePointAt(0)!;
    bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    units += ch.length;
  }
  return units + 1;
}

/** Where a squiggle ends: the end of the word or sign at `column`, at least one character. */
export function wordEnd(line: string, column: number): number {
  const m = /^(?:[\p{L}\p{N}_.%]+|\S)/u.exec(line.slice(column - 1));
  return column + (m ? m[0].length : 1);
}

/** Start and end (UTF-16 offsets) of each cell of a table row; `\|` is part of a cell. */
export function cellSpans(line: string): [number, number][] {
  const cuts: number[] = [];
  for (let i = 0; i < line.length; i++) {
    if (line[i] === "\\") i++;
    else if (line[i] === "|") cuts.push(i);
  }
  return cuts.slice(1).map((end, i) => [cuts[i] + 1, end]);
}

/** One value shown inside the text, behind what was written there. */
export interface Hint { line: number; column: number; text: string }

/**
 * The calculated values of a book as hints: behind each constant that is a formula and in each calculated cell.
 *
 * @param lines the text the book was made from, by line
 * @param from,to the lines on screen; only those get hints, so a long sheet costs no more than a short one (CWE-400)
 */
export function valueHints(book: SheetBook, lines: string[], from: number, to: number): Hint[] {
  const out: Hint[] = [];
  const seen = (l: number) => l >= from && l <= to && l <= lines.length;
  for (const c of book.consts) {
    // `const A = 5ms` needs no hint: the value is what is written.
    if (seen(c.line) && c.value !== null && c.value.replace(/\s/g, "") !== c.formula.replace(/\s/g, "")) out.push({ line: c.line, column: lines[c.line - 1].trimEnd().length + 1, text: ` = ${c.value}` });
  }
  for (const s of book.sheets) for (const r of s.rows) {
    if (!seen(r.line)) continue;
    const spans = cellSpans(lines[r.line - 1]);
    r.cells.forEach((c, i) => {
      if (c.kind === "input" || c.value === null || !spans[i]) return;
      const [a, b] = spans[i];
      const written = lines[r.line - 1].slice(a, b).trimEnd().length;
      out.push({ line: r.line, column: a + written + 1, text: ` ${c.value}` });
    });
  }
  return out;
}

/** The smallest single replacement that turns `before` into `after`, so an edit keeps the cursor and can be undone. */
export function oneEdit(before: string, after: string): { start: number; end: number; text: string } | null {
  if (before === after) return null;
  const max = Math.min(before.length, after.length);
  let a = 0;
  while (a < max && before[a] === after[a]) a++;
  let z = 0;
  while (z < max - a && before[before.length - 1 - z] === after[after.length - 1 - z]) z++;
  return { start: a, end: before.length - z, text: after.slice(a, after.length - z) };
}
