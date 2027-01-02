/**
 * markdown.ts -- a small Markdown reader for the page preview (roadmap OMS-I2, docs/features/sheets-and-checkers.md).
 *
 * Purpose: turns Markdown into plain data: headings, paragraphs, lists, quotes, code, tables and rules, with bold,
 * italic, code and links inside a line. That is what report pages use. Anything else stays visible as it is written.
 * Trust boundary: the text is untrusted. Security: this file makes no HTML; the view builds React elements from the
 * data, so markup in a page is shown as text (CWE-79). Links carry no address to click (no way out of the app). Blocks
 * and nesting are capped, and the patterns can't backtrack over long lines (CWE-400, CWE-1333).
 * Dependencies: none (a Markdown library would be a new dependency for a preview).
 */

/** A piece of a line. `link` keeps its address as text for the tooltip. */
export type Inline =
  | { t: "text"; text: string }
  | { t: "code"; text: string }
  | { t: "bold"; inner: Inline[] }
  | { t: "italic"; inner: Inline[] }
  | { t: "link"; text: string; to: string };

export type Block =
  | { t: "heading"; level: number; text: Inline[] }
  | { t: "para"; text: Inline[] }
  | { t: "code"; text: string }
  | { t: "quote"; text: Inline[] }
  | { t: "list"; ordered: boolean; items: { depth: number; text: Inline[] }[] }
  | { t: "table"; head: Inline[][]; rows: Inline[][][] }
  | { t: "rule" };

/** Most blocks of one page, and most rows of one table that are shown. */
export const MAX_BLOCKS = 2_000;
export const MAX_ROWS = 1_000;

const ENTITIES: Record<string, string> = { "&lt;": "<", "&gt;": ">", "&amp;": "&", "&quot;": '"', "&#39;": "'" };
const plain = (s: string) => s.replace(/&(?:lt|gt|amp|quot|#39);/g, (e) => ENTITIES[e]);

/** Reads one line of text. `depth` stops nesting at 4 levels; deeper marks stay as text (CWE-674). */
export function inline(src: string, depth = 0): Inline[] {
  const out: Inline[] = [];
  let text = "";
  const flush = () => { if (text) out.push({ t: "text", text: plain(text) }); text = ""; };
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === "\\" && i + 1 < src.length && /[!-/:-@[-`{-~]/.test(src[i + 1])) { text += src[i + 1]; i += 2; continue; }
    if (c === "`") {
      const end = src.indexOf("`", i + 1);
      if (end > i) { flush(); out.push({ t: "code", text: src.slice(i + 1, end) }); i = end + 1; continue; }
    }
    if (c === "*" && depth < 4) {
      const mark = src[i + 1] === "*" ? "**" : "*";
      const end = src.indexOf(mark, i + mark.length);
      if (end > i + mark.length && src[i + mark.length] !== " ") {
        flush();
        out.push({ t: mark === "**" ? "bold" : "italic", inner: inline(src.slice(i + mark.length, end), depth + 1) });
        i = end + mark.length;
        continue;
      }
    }
    if (c === "[") {
      const close = src.indexOf("](", i);
      const end = close > 0 ? src.indexOf(")", close) : -1;
      if (end > 0 && !src.slice(i + 1, close).includes("[")) {
        flush();
        out.push({ t: "link", text: plain(src.slice(i + 1, close).replace(/[`*]/g, "")), to: src.slice(close + 2, end) });
        i = end + 1;
        continue;
      }
    }
    text += c;
    i++;
  }
  flush();
  return out;
}

/** The cells of a table line; `\|` belongs to a cell. */
function cells(line: string): string[] {
  const out: string[] = [];
  let cell = "";
  const s = line.trim().replace(/^\|/, "");
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\\" && s[i + 1] === "|") { cell += "|"; i++; } else if (s[i] === "|") { out.push(cell.trim()); cell = ""; } else cell += s[i];
  }
  if (cell.trim()) out.push(cell.trim());
  return out;
}

const isTable = (l: string) => l.trimStart().startsWith("|");
const isRuleOfTable = (l: string | undefined) => l !== undefined && isTable(l) && /^[\s|:-]+$/.test(l) && l.includes("-");
const listMark = (l: string) => /^(\s*)(?:([-*+])|(\d{1,9})[.)])\s+(.*)$/.exec(l);

/** Reads a page. At most MAX_BLOCKS blocks; `cut` says that the page goes on. */
export function markdown(src: string): { blocks: Block[]; cut: boolean } {
  const lines = src.replace(/\r\n?/g, "\n").split("\n");
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    if (blocks.length >= MAX_BLOCKS) return { blocks, cut: true };
    const l = lines[i];
    const t = l.trim();
    if (!t) { i++; continue; }
    if (t.startsWith("<!--")) {
      // A comment is not part of the page.
      while (i < lines.length && !lines[i].includes("-->")) i++;
      i++;
      continue;
    }
    const fence = /^(`{3,}|~{3,})/.exec(t)?.[1];
    if (fence) {
      const body: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(fence)) body.push(lines[i++]);
      i++;
      blocks.push({ t: "code", text: body.join("\n") });
      continue;
    }
    const h = /^(#{1,6})\s+(.*)$/.exec(t);
    if (h) { blocks.push({ t: "heading", level: h[1].length, text: inline(h[2]) }); i++; continue; }
    if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(t)) { blocks.push({ t: "rule" }); i++; continue; }
    if (isTable(l) && isRuleOfTable(lines[i + 1])) {
      const head = cells(l).map((c) => inline(c));
      const rows: Inline[][][] = [];
      i += 2;
      for (; i < lines.length && isTable(lines[i]); i++) if (rows.length < MAX_ROWS) rows.push(cells(lines[i]).map((c) => inline(c)));
      blocks.push({ t: "table", head, rows });
      continue;
    }
    if (t.startsWith(">")) {
      const body: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) body.push(lines[i++].trim().replace(/^>\s?/, ""));
      blocks.push({ t: "quote", text: inline(body.join(" ")) });
      continue;
    }
    const first = listMark(l);
    if (first) {
      const items: { depth: number; src: string }[] = [];
      for (; i < lines.length && lines[i].trim(); i++) {
        const m = listMark(lines[i]);
        // A line without a mark belongs to the item before it.
        if (m) items.push({ depth: Math.min(6, Math.floor(m[1].length / 2)), src: m[4] });
        else items[items.length - 1].src += ` ${lines[i].trim()}`;
      }
      blocks.push({ t: "list", ordered: first[3] !== undefined, items: items.map((x) => ({ depth: x.depth, text: inline(x.src) })) });
      continue;
    }
    const body = [t];
    i++;
    while (i < lines.length && lines[i].trim() && !/^(?:#{1,6}\s|>|`{3}|~{3}|<!--)/.test(lines[i].trim()) && !isTable(lines[i]) && !listMark(lines[i])) body.push(lines[i++].trim());
    blocks.push({ t: "para", text: inline(body.join(" ")) });
  }
  return { blocks, cut: false };
}
