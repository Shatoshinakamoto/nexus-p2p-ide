/**
 * File: site/tools/roadmap.mjs
 * Purpose: Builds the Roadmap page of the IDE site from the repository's own status lists, so the page never states
 *          more than those lists do.
 * Inputs:  docs/ROADMAP.md (checkbox items), docs/roadmap/HYBRID-IDE-ADE-PLAN.md (task table) and
 *          HistoryTest/INDEX.csv (one line per archived test run). All three are reviewed repository files.
 * Outputs: HTML text for site/tools/build.mjs. Writes nothing, opens no network connection.
 * Security: every text taken from a document is escaped (CWE-79). Items are cut to a fixed length (CWE-400). The
 *           patterns below are anchored and have no nested repeats (CWE-1333). A missing file or an empty list stops
 *           the build, so the page can not silently claim that nothing is open (fail closed, CWE-754).
 * Dependencies: Node standard library, plus `esc` and `escAttr` from ecosystem.mjs.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { esc, escAttr } from './ecosystem.mjs';

/** Status of a row as shown on the page: key -> [label, meaning]. */
export const ROW_STATUS = {
  done: ['Done', 'The plan marks it as built. That is what the plan says, not a second check of the code.'],
  partial: ['Partly done', 'Some of it is built. The plan names what is missing.'],
  open: ['Open', 'Not built, or a check on a real computer is still missing.'],
};
const TEXT_MAX = 170;

/** Turns one line of plan Markdown into short plain text: links keep their label, code marks and bold are dropped. */
export function plain(md, max = TEXT_MAX) {
  let t = String(md).replace(/\[([^\]]{0,200})\]\([^)]{0,300}\)/g, '$1').replace(/[`*]/g, '').replace(/\s+/g, ' ').trim();
  // File names in brackets help in the repository but not on the page.
  t = t.replace(/ ?\((?:page|[^()]{0,160}\.(?:md|rs)[^()]{0,160})\)/g, '');
  // The page speaks about the project, not about the people in it.
  t = t.replace(/\bPheonix's\b/g, "the maintainer's").replace(/\bPheonix\b/g, 'the maintainer');
  if (t.length <= max) return t;
  const cut = t.slice(0, max);
  return `${cut.slice(0, Math.max(cut.lastIndexOf(' '), 1)).replace(/[,;:(]+$/, '')} …`;
}

/**
 * Keeps the project's private repository off the public page.
 * SECURITY: plan files of this public repository name it in passing. A name in a list of partners is cut out; a row
 * that is about it is left out as a whole (CWE-200).
 * @param {string} raw One line of a plan file.
 * @returns {string|null} The line to use, or null to leave the row out.
 */
export function publicLine(raw) {
  const line = String(raw).replace(/\bP2P-AI-Private\/(?=nexus-engine\b)/g, '');
  return /P2P-AI-Private|nexus-p2p-private|private fork/i.test(line) ? null : line;
}

/** The part of an item that says what it is: up to its first full stop, date note or pull request number. */
function firstPart(text) {
  const stop = [/\. /, / \((?:#|20\d\d-|\[|owner|this branch|on #)/, / Built 20\d\d/, / Done 20\d\d/].map((re) => text.search(re)).filter((i) => i > 0);
  return stop.length ? text.slice(0, Math.min(...stop)) : text;
}

/**
 * Reads the checkbox items of docs/ROADMAP.md.
 * @param {string} md The file's text.
 * @returns {{section:string, status:'done'|'partial'|'open', depth:number, name:string, text:string}[]}
 */
export function parseChecklist(md) {
  const rows = []; let section = '';
  for (const raw of String(md).replace(/\r\n/g, '\n').split('\n')) {
    const line = publicLine(raw);
    if (line === null) continue;
    const h = /^## (.{1,120})$/.exec(line);
    if (h) { section = plain(h[1]).replace(/ \(.*$/, ''); continue; }
    const m = /^( {0,6})- \[([x~ ])\] (.+)$/.exec(line);
    if (!m) continue;
    const bold = /^\*\*(.{1,120}?)\*\*:? ?(.*)$/.exec(m[3]);
    const code = /^([A-Z]\d{1,2}[a-z]) (.*)$/.exec(m[3]);
    const [name, text] = bold ? [bold[1], bold[2]] : code ? [code[1], code[2]] : ['', m[3]];
    rows.push({ section, status: { x: 'done', '~': 'partial', ' ': 'open' }[m[2]], depth: m[1].length ? 1 : 0, name: plain(name, 90).replace(/:$/, ''), text: plain(firstPart(plain(text, 2000))) });
  }
  return rows;
}

/**
 * Reads the task table of docs/roadmap/HYBRID-IDE-ADE-PLAN.md (rows that start with an HX id).
 * @param {string} md The file's text.
 * @returns {{id:string, text:string, status:'done'|'partial'|'open'}[]}
 */
export function parseTasks(md) {
  const rows = [];
  for (const raw of String(md).replace(/\r\n/g, '\n').split('\n')) {
    const line = publicLine(raw);
    if (line === null) continue;
    if (!/^\| HX-\d{1,3} \|/.test(line)) continue;
    const c = line.split('|').map((s) => s.trim());
    const word = c[3].toLowerCase();
    rows.push({ id: c[1], text: plain(c[2]), status: word.startsWith('done') ? 'done' : /^part/.test(word) ? 'partial' : 'open' });
  }
  return rows;
}

/** Counts archived test runs by verdict. The verdict is column 7, before any quoted text. */
export function countRuns(csv) {
  const out = { total: 0, pass: 0, fail: 0, partial: 0, invalid: 0 };
  for (const line of String(csv).replace(/\r\n/g, '\n').split('\n').slice(1)) {
    if (!line) continue;
    out.total += 1;
    const v = line.split(',')[6];
    if (Object.hasOwn(out, v) && v !== 'total') out[v] += 1;
  }
  return out;
}

const badge = (s) => `<span class="chip ${{ done: 'chip-real', partial: 'chip-warn', open: 'chip-req' }[s]}" title="${escAttr(ROW_STATUS[s][1])}">${ROW_STATUS[s][0]}</span>`;

/**
 * The body of the Roadmap page.
 * @param {string} repoDir Repository root.
 * @param {string} repoUrl Public address of the repository.
 * @returns {string} HTML.
 */
export function roadmapPageHtml(repoDir, repoUrl) {
  const read = (p) => readFileSync(join(repoDir, p), 'utf8');
  const items = parseChecklist(read('docs/ROADMAP.md'));
  const tasks = parseTasks(read('docs/roadmap/HYBRID-IDE-ADE-PLAN.md'));
  const runs = countRuns(read('HistoryTest/INDEX.csv'));
  if (!items.length || !tasks.length || !runs.total) throw new Error('roadmap page: a status list is empty or changed its form');
  const all = [...items, ...tasks];
  const n = (s) => all.filter((r) => r.status === s).length;
  const file = (p) => `<a rel="noopener noreferrer" href="${escAttr(`${repoUrl}/blob/main/${p}`)}"><code>${esc(p)}</code></a>`;
  const sections = [...new Set(items.map((r) => r.section))];
  const table = (head, rows) => `<div class="table-wrap"><table><thead><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
  return `
<h1>Roadmap</h1>
<p>This page is written from the plan files of the repository each time the site is built. A row says what the plan says. "Done" means that the plan marks it as built; the archived test runs show what was tested.</p>

<div class="stats">
  <span class="stat"><b>${n('done')}</b> rows marked done</span>
  <span class="stat"><b>${n('partial')}</b> partly done</span>
  <span class="stat"><b>${n('open')}</b> open</span>
  <span class="stat"><b>${runs.total}</b> archived test runs</span>
</div>

<h2>Still open or partly done</h2>
${table(['Row', 'What it is', 'Status'], all.filter((r) => r.status !== 'done').map((r) => `<tr><td><strong>${esc(r.id || r.name)}</strong></td><td>${esc(r.text)}</td><td>${badge(r.status)}</td></tr>`))}
<p>Several finished parts still wait for a check on a real Windows, macOS or Linux desktop. The rows above name them, and ${file('docs/ROADMAP.md')} has the details.</p>

${sections.map((sec) => `<h2>${esc(sec)}</h2>
${table(['Row', 'What it is', 'Status'], items.filter((r) => r.section === sec).map((r) => `<tr><td>${r.depth ? '' : '<strong>'}${esc(r.name)}${r.depth ? '' : '</strong>'}</td><td>${esc(r.text)}</td><td>${badge(r.status)}</td></tr>`))}`).join('\n\n')}

<h2>Agent workspace inside the editor</h2>
<p>The tasks that turn the editor into a workspace for coding agents too, from ${file('docs/roadmap/HYBRID-IDE-ADE-PLAN.md')}.</p>
${table(['Task', 'What it is', 'Status'], tasks.map((r) => `<tr><td><strong>${esc(r.id)}</strong></td><td>${esc(r.text)}</td><td>${badge(r.status)}</td></tr>`))}

<h2>Test runs</h2>
<p>The folder <a rel="noopener noreferrer" href="${escAttr(`${repoUrl}/tree/main/HistoryTest`)}"><code>HistoryTest</code></a> keeps every recorded run: ${runs.pass} passed, ${runs.fail} failed, ${runs.partial} partly passed and ${runs.invalid} were marked as not valid. Failed runs stay in the archive.</p>

<h2>Generated idea lists</h2>
<p>The folder <code>docs/roadmap</code> also holds very long generated lists (their names start with <code>UNIVERSAL</code>). They are idea lists, not finished features. A script made them by combining areas, operations and kinds of checks. An audit on 2026-12-19 found that the word "verified" in them only means that a check counted the rows and their form. Their size says nothing about progress.</p>
`;
}
