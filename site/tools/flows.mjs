/**
 * File: site/tools/flows.mjs
 * Purpose: The rules for the "Visuals" page of the NEXUS P2P IDE site. Each visual is a four-step walk through one
 *          feature. This module loads the flow files, validates them, checks every cited source file and name
 *          against the repository, and renders the page markup. The site builder (build.mjs), the site checker
 *          (check.mjs), the command line checker (check-flows.mjs) and the tests (flows.test.mjs) all use it, so
 *          there is one set of rules.
 * Inputs:  site/tools/flows/<id>.json (one file per flow, written by people or by Claude and reviewed in a pull
 *          request) and site/tools/flows-legacy.json (older flows that were never checked against the code; the
 *          file goes away when the last one is converted). Source files of this repository are read to confirm
 *          that a cited file exists and holds the cited names. Nothing is fetched from the network.
 * Outputs: plain data (problem lists) and HTML strings for the builder. This module writes no file.
 * Trust boundary: a flow file is text that ends up in a public page. It is treated as untrusted input: every field
 *          is checked against an allow-list (type, length, pattern, fixed vocabulary) and every string is escaped
 *          before it enters HTML.
 * Security controls:
 *   - CWE-79 (cross-site scripting): all flow text is escaped by `esc`; the only link is built from a fixed
 *     repository address plus a path that passed `cleanPath`.
 *   - CWE-22 / CWE-59 (path traversal, link following): a cited path must be relative, free of `..`, and its real
 *     location must stay inside the repository; a link that leaves the repository is refused.
 *   - CWE-20 (input validation): unknown keys, wrong types, over-long text and unknown vocabulary are refused.
 *   - CWE-400 (resource use): at most MAX_FLOWS flow files of MAX_FLOW_BYTES each; a cited source file larger than
 *     MAX_SOURCE_BYTES is refused instead of read.
 *   - CWE-1104 / NIST SP 800-53 SA-11 (honest claims): a flow may only name code that exists, and the wording
 *     check refuses words that claim a measurement, a certification or a guarantee.
 *   - NIST SP 800-53 SI-10 (information input validation) for the points above.
 * Dependencies: Node.js built-in modules only (node:fs, node:path). No package is installed for this file.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';

/** Most flow files the loader accepts (CWE-400). */
export const MAX_FLOWS = 200;
/** Largest flow file in bytes (CWE-400). */
export const MAX_FLOW_BYTES = 16 * 1024;
/** Largest cited source file the checker reads, in bytes (CWE-400). */
export const MAX_SOURCE_BYTES = 2 * 1024 * 1024;

/** The page groups a flow can belong to, with the label the reader sees. */
export const CATEGORIES = Object.freeze({
  editor: 'Editor & Workspace',
  security: 'Security & Confinement',
  sandbox: 'Sandboxes & Runners',
  gateway: 'Gateways & Ecosystem',
  extensions: 'Extensions & Profiles',
});

/** Whether the feature is switched on, with the label and the chip style the reader sees. */
export const STATUSES = Object.freeze({
  on: { label: 'On by default', chip: 'chip-real' },
  'opt-in': { label: 'Off until you switch it on', chip: 'chip-warn' },
  experimental: { label: 'Experimental', chip: 'chip-warn' },
  planned: { label: 'Partly built', chip: 'chip-req' },
});

/** What a step does, with the short label drawn in the diagram. */
export const KINDS = Object.freeze({
  input: 'You do this',
  check: 'Checks',
  refuse: 'Refuses',
  ask: 'Asks you first',
  store: 'Stores',
  run: 'Runs',
  send: 'Sends',
  show: 'Shows',
});

/** Length limits for flow text, in characters. */
export const LIMITS = Object.freeze({
  title: 70, summary: 320, statusNote: 240, zone: 28, node: 20, stepTitle: 60, body: 360, symbols: 4,
});

/** The note shown on a flow that was never checked against the code. */
export const LEGACY_NOTE = 'Older illustration. It has not been checked against the code yet.';

/** File types a flow may cite as source. Documentation pages are not source code, so `.md` is not here. */
const SOURCE_EXT = /\.(?:rs|ts|tsx|js|mjs|cjs|json|toml|py|ps1|sh|ya?ml|html|css|iss|nsh)$/;
/** Top-level folders a flow may not cite: generated pages, documentation and test records are not the feature. */
const NOT_SOURCE = /^(?:site|docs|HistoryTest|node_modules|target)\//;
const ID_RE = /^[a-z0-9][a-z0-9-]{1,59}$/;
const SYMBOL_RE = /^[A-Za-z_$][A-Za-z0-9_$-]{1,63}$/;

/**
 * Words a flow may not use, each with the reason shown to the author. SECURITY: a public page must not claim a
 * measurement, a certification or a guarantee that no recorded test backs (CLAUDE.md section 8), and must not
 * name the private repository.
 */
const FORBIDDEN_TEXT = [
  [/guarantee/i, 'claims a guarantee'],
  [/unbreakable|military[- ]grade|bullet[- ]?proof/i, 'claims more than code can show'],
  [/\bcertified\b|\bcompliant\b|\bcompliance\b/i, 'claims a certification; formal compliance needs an assessment'],
  [/100\s?%/, 'claims a total that was not measured'],
  [/\bbenchmark|\bmeasured\b|\bfast(?:er|est)\b|\bspeed-?up\b/i, 'claims a measurement; this page shows no measurements'],
  [/nexus-p2p-private|p2p-ai-private/i, 'names the private repository'],
];

/**
 * Escape text for HTML element content and double-quoted attributes.
 * @param {unknown} s any value; it is turned into a string first
 * @returns {string} the text with & < > " ' replaced by entities
 * Security: the single output encoder for flow text (CWE-79).
 */
export function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/**
 * Check one text field.
 * @param {string[]} problems list to add to
 * @param {string} where field name for the message
 * @param {unknown} v the value
 * @param {number} max most characters allowed
 * @returns {void}
 * Security: refuses non-strings, empty text, control characters (CWE-20) and wording that overclaims.
 */
function textField(problems, where, v, max) {
  if (typeof v !== 'string' || !v.trim()) { problems.push(`${where}: must be text`); return; }
  if (v !== v.trim()) problems.push(`${where}: has a space at the start or end`);
  if (v.length > max) problems.push(`${where}: ${v.length} characters, the limit is ${max}`);
  // SECURITY: no control characters or line breaks, so text cannot break out of an attribute or a list item.
  if (/[\u0000-\u001f\u007f\u2028\u2029]/.test(v)) problems.push(`${where}: holds a control character or line break`);
  for (const [re, why] of FORBIDDEN_TEXT) if (re.test(v)) problems.push(`${where}: ${why} ("${(v.match(re) || [''])[0]}")`);
}

/**
 * Check the shape of a cited path without touching the disk.
 * @param {unknown} p the path from a flow file
 * @returns {string|null} a reason it is refused, or null when the shape is fine
 * Security: relative POSIX path only, no `..`, no drive or scheme, an allow-listed file type (CWE-22).
 */
export function cleanPath(p) {
  if (typeof p !== 'string' || !p) return 'must be a path';
  if (p.length > 160) return 'is longer than 160 characters';
  if (!/^[A-Za-z0-9._/-]+$/.test(p)) return 'may hold only letters, digits, dot, dash, underscore and /';
  if (p.startsWith('/') || p.includes('//') || p.split('/').some((part) => part === '..' || part === '.' || part === '')) return 'must be a plain relative path';
  if (NOT_SOURCE.test(p)) return 'points at pages, documentation or test records, not at the feature\'s code';
  if (!SOURCE_EXT.test(p)) return 'is not a source file type this page may cite';
  return null;
}

/**
 * Validate one flow object (shape, vocabulary, lengths, wording). Does not read the repository.
 * @param {unknown} flow parsed JSON of one flow file
 * @param {string} [expectId] the id the file name promises
 * @returns {string[]} problems, empty when the flow is well formed
 * Security: allow-list validation of every key and value before any of it is rendered (CWE-20, CWE-79).
 */
export function validateFlow(flow, expectId) {
  const problems = [];
  if (!flow || typeof flow !== 'object' || Array.isArray(flow)) return ['must be an object'];
  const allowed = ['id', 'order', 'title', 'summary', 'cat', 'status', 'statusNote', 'zones', 'stages'];
  for (const k of Object.keys(flow)) if (!allowed.includes(k)) problems.push(`unknown key "${k}"`);
  if (typeof flow.id !== 'string' || !ID_RE.test(flow.id)) problems.push('id: lower-case letters, digits and dashes, 2 to 60 characters');
  else if (expectId && flow.id !== expectId) problems.push(`id: "${flow.id}" does not match the file name "${expectId}"`);
  if (!Number.isInteger(flow.order) || flow.order < 1 || flow.order > 9999) problems.push('order: a whole number from 1 to 9999');
  textField(problems, 'title', flow.title, LIMITS.title);
  textField(problems, 'summary', flow.summary, LIMITS.summary);
  if (!Object.hasOwn(CATEGORIES, flow.cat)) problems.push(`cat: one of ${Object.keys(CATEGORIES).join(', ')}`);
  if (!Object.hasOwn(STATUSES, flow.status)) problems.push(`status: one of ${Object.keys(STATUSES).join(', ')}`);
  textField(problems, 'statusNote', flow.statusNote, LIMITS.statusNote);
  if (!Array.isArray(flow.zones) || flow.zones.length !== 3) problems.push('zones: exactly 3 labels (step 1, steps 2 and 3, step 4)');
  else flow.zones.forEach((z, i) => textField(problems, `zones[${i}]`, z, LIMITS.zone));
  if (!Array.isArray(flow.stages) || flow.stages.length !== 4) { problems.push('stages: exactly 4 steps'); return problems; }
  flow.stages.forEach((st, i) => {
    const at = `stages[${i}]`;
    if (!st || typeof st !== 'object' || Array.isArray(st)) { problems.push(`${at}: must be an object`); return; }
    const ok = ['node', 'title', 'body', 'kind', 'path', 'symbols'];
    for (const k of Object.keys(st)) if (!ok.includes(k)) problems.push(`${at}: unknown key "${k}"`);
    textField(problems, `${at}.node`, st.node, LIMITS.node);
    textField(problems, `${at}.title`, st.title, LIMITS.stepTitle);
    textField(problems, `${at}.body`, st.body, LIMITS.body);
    if (!Object.hasOwn(KINDS, st.kind)) problems.push(`${at}.kind: one of ${Object.keys(KINDS).join(', ')}`);
    const why = cleanPath(st.path);
    if (why) problems.push(`${at}.path: ${why}`);
    if (!Array.isArray(st.symbols) || st.symbols.length < 1 || st.symbols.length > LIMITS.symbols) problems.push(`${at}.symbols: 1 to ${LIMITS.symbols} names`);
    else {
      st.symbols.forEach((s, j) => { if (typeof s !== 'string' || !SYMBOL_RE.test(s)) problems.push(`${at}.symbols[${j}]: a plain name from the code`); });
      if (new Set(st.symbols).size !== st.symbols.length) problems.push(`${at}.symbols: the same name twice`);
    }
  });
  return problems;
}

/**
 * Confirm that every step of a flow cites a file that exists in the repository and holds the cited names.
 * @param {object} flow a flow that passed validateFlow
 * @param {string} repoDir absolute path of the repository root
 * @returns {string[]} problems, empty when every citation holds
 * Security: the real location of each file must stay inside the repository (CWE-22, CWE-59), only regular files
 * are read, and a file over MAX_SOURCE_BYTES is refused (CWE-400).
 */
export function checkFlowSources(flow, repoDir) {
  const problems = [];
  const root = realpathSync(repoDir);
  const cache = new Map();
  flow.stages.forEach((st, i) => {
    const at = `stages[${i}]`;
    if (cleanPath(st.path)) return; // already reported by validateFlow
    const abs = resolve(root, st.path);
    let text = cache.get(abs);
    if (text === undefined) {
      if (!existsSync(abs)) { problems.push(`${at}.path: ${st.path} is not in the repository`); return; }
      const real = realpathSync(abs);
      // SECURITY: a link that points outside the repository is refused, so the page can only cite this repository.
      if (real !== root && !real.startsWith(root + sep)) { problems.push(`${at}.path: ${st.path} leaves the repository`); return; }
      const info = statSync(real);
      if (!info.isFile()) { problems.push(`${at}.path: ${st.path} is not a file`); return; }
      if (info.size > MAX_SOURCE_BYTES) { problems.push(`${at}.path: ${st.path} is too large to check`); return; }
      text = readFileSync(real, 'utf8');
      cache.set(abs, text);
    }
    for (const sym of st.symbols || []) {
      if (typeof sym !== 'string' || !SYMBOL_RE.test(sym)) continue;
      // Whole-name match: `open` must not be satisfied by `reopen_all`. The name is escaped, so it is plain text.
      const re = new RegExp(`(?<![A-Za-z0-9_$])${sym.replace(/[$-]/g, '\\$&')}(?![A-Za-z0-9_$])`);
      if (!re.test(text)) problems.push(`${at}.symbols: "${sym}" is not in ${st.path}`);
    }
  });
  return problems;
}

/**
 * Load every flow file of the site.
 * @param {string} siteDir absolute path of site/
 * @returns {{id: string, file: string, flow: object|null, problems: string[]}[]} one entry per file, sorted by id
 * Security: reads only regular `.json` files directly inside site/tools/flows, bounded in count and size
 * (CWE-400); a file that does not parse or validate is returned with its problems instead of being used.
 */
export function loadFlows(siteDir) {
  const dir = join(siteDir, 'tools', 'flows');
  if (!existsSync(dir)) return [];
  const names = readdirSync(dir).filter((n) => n.endsWith('.json')).sort();
  if (names.length > MAX_FLOWS) throw new Error(`flows: ${names.length} files, the limit is ${MAX_FLOWS}`);
  return names.map((name) => {
    const id = name.slice(0, -5);
    const file = join(dir, name);
    const info = lstatSync(file);
    // SECURITY: a link or an oversized file is refused before it is read.
    if (!info.isFile()) return { id, file, flow: null, problems: ['is not a regular file'] };
    if (info.size > MAX_FLOW_BYTES) return { id, file, flow: null, problems: [`is larger than ${MAX_FLOW_BYTES} bytes`] };
    let flow;
    try { flow = JSON.parse(readFileSync(file, 'utf8')); } catch { return { id, file, flow: null, problems: ['is not valid JSON'] }; }
    const problems = validateFlow(flow, id);
    return { id, file, flow: problems.length ? null : flow, problems };
  });
}

/**
 * Load the older flows that have not been checked against the code.
 * @param {string} siteDir absolute path of site/
 * @returns {Record<string, object>} id to legacy flow; empty when the file is gone
 * Security: the file is committed with the site and its text is escaped on output like any other (CWE-79); a
 * malformed file throws, which stops the build (fail closed).
 */
export function loadLegacy(siteDir) {
  const file = join(siteDir, 'tools', 'flows-legacy.json');
  if (!existsSync(file)) return {};
  const data = JSON.parse(readFileSync(file, 'utf8'));
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('flows-legacy.json: must be an object');
  for (const [id, f] of Object.entries(data)) {
    const bad = !ID_RE.test(id) || !f || !Number.isInteger(f.order) || typeof f.title !== 'string' || typeof f.summary !== 'string'
      || !Object.hasOwn(CATEGORIES, f.cat) || !Array.isArray(f.zones) || f.zones.length !== 3 || !Array.isArray(f.stages) || f.stages.length !== 4
      || f.stages.some((s) => !s || typeof s.node !== 'string' || typeof s.title !== 'string' || typeof s.body !== 'string');
    if (bad) throw new Error(`flows-legacy.json: entry "${id}" is malformed`);
  }
  return data;
}

/**
 * The flows the page shows, in page order: every valid flow file, then every legacy flow that has no file yet.
 * @param {string} siteDir absolute path of site/
 * @returns {{flows: object[], entries: object[], legacyIds: string[]}} `flows` carry `legacy: true` when unchecked
 * Security: an invalid flow file is left out of the page (and reported by the checker), never rendered.
 */
export function pageFlows(siteDir) {
  const entries = loadFlows(siteDir);
  const legacy = loadLegacy(siteDir);
  const have = new Set(entries.map((e) => e.id));
  const flows = entries.filter((e) => e.flow).map((e) => e.flow);
  const legacyIds = [];
  for (const [id, f] of Object.entries(legacy)) {
    if (have.has(id)) continue;
    legacyIds.push(id);
    flows.push({ ...f, id, legacy: true });
  }
  flows.sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));
  return { flows, entries, legacyIds };
}

/**
 * Render one flow as a page section. The steps are a plain list that reads without JavaScript; the page script
 * turns it into the clickable diagram.
 * @param {object} flow a validated flow, or a legacy flow with `legacy: true`
 * @param {number} n the number shown before the title
 * @param {string} repoUrl the public address of this repository, without a trailing slash
 * @returns {string} HTML for the section
 * Security: every value is escaped (CWE-79); the one link is the fixed repository address plus a path that
 * passed `cleanPath`, opened with rel="noopener" (CWE-1022).
 */
export function flowPanelHtml(flow, n, repoUrl) {
  const status = flow.legacy ? null : STATUSES[flow.status];
  const chip = flow.legacy
    ? '<span class="chip chip-warn">Not checked against the code</span>'
    : `<span class="chip ${status.chip}">${esc(status.label)}</span>`;
  const note = flow.legacy ? LEGACY_NOTE : flow.statusNote;
  const steps = flow.stages.map((st, i) => {
    const code = flow.legacy ? '' : `
      <p class="viz-code">In the code: <a href="${esc(repoUrl)}/blob/main/${esc(st.path)}" rel="noopener"><code>${esc(st.path)}</code></a> · ${st.symbols.map((s) => `<code>${esc(s)}</code>`).join(', ')}</p>`;
    const kind = flow.legacy ? '' : ` data-kind="${esc(st.kind)}"`;
    const kindPill = flow.legacy ? '' : `<span class="viz-kind viz-kind-${esc(st.kind)}">${esc(KINDS[st.kind])}</span>`;
    return `    <li class="viz-step" data-node="${esc(st.node)}"${kind}>
      <h3 class="viz-step-title">${i + 1}. ${esc(st.title.replace(/^\d+\.\s*/, ''))}${kindPill ? ` ${kindPill}` : ''}</h3>
      <p>${esc(st.body)}</p>${code}
    </li>`;
  }).join('\n');
  return `<section class="viz-panel" id="flow-${esc(flow.id)}" data-viz-flow="${esc(flow.id)}" data-viz-cat="${esc(flow.cat)}"${flow.legacy ? ' data-viz-legacy' : ''}>
  <div class="viz-head"><h2>${n}. ${esc(flow.title)}</h2><span class="viz-head-pills"><span class="viz-cat-pill">${esc(CATEGORIES[flow.cat])}</span>${chip}</span></div>
  <p>${esc(flow.summary)}</p>
  <p class="viz-status-note">${esc(note)}</p>
  <ol class="viz-steps" data-viz-steps data-zone-a="${esc(flow.zones[0])}" data-zone-b="${esc(flow.zones[1])}" data-zone-c="${esc(flow.zones[2])}">
${steps}
  </ol>
</section>`;
}

/**
 * Render the filter bar and every flow section of the Visuals page.
 * @param {object[]} flows the list from pageFlows
 * @param {string} repoUrl the public address of this repository
 * @returns {string} HTML
 * Security: counts and labels come from this module's fixed tables; flow text is escaped in flowPanelHtml.
 */
export function flowsPageHtml(flows, repoUrl) {
  const used = Object.keys(CATEGORIES).filter((c) => flows.some((f) => f.cat === c));
  const buttons = used.map((c) => `    <button type="button" class="viz-filter-btn" data-viz-filter="${esc(c)}" aria-pressed="false">${esc(CATEGORIES[c])}</button>`).join('\n');
  return `<div class="viz-toolbar" role="region" aria-label="Filter the visuals">
  <div class="viz-filter-group">
    <button type="button" class="viz-filter-btn" data-viz-filter="all" aria-pressed="true">All (${flows.length})</button>
${buttons}
  </div>
  <div class="viz-search-wrap">
    <input type="search" class="viz-search-input" data-viz-search placeholder="Filter ${flows.length} visuals (for example: keychain, sandbox)" aria-label="Filter the visuals">
    <span class="viz-count-badge" data-viz-count>${flows.length} / ${flows.length} visuals</span>
  </div>
</div>

${flows.map((f, i) => flowPanelHtml(f, i + 1, repoUrl)).join('\n\n')}`;
}

/**
 * Check every flow of the site.
 * @param {{siteDir: string, repoDir: string, strict?: boolean, only?: string}} opts `strict` also fails on any
 *        legacy flow; `only` limits the check to one flow id
 * @returns {{problems: {id: string, msg: string}[], checked: string[], legacy: string[]}}
 * Security: read only. A flow file that fails validation is reported and its sources are not read.
 */
export function checkFlows({ siteDir, repoDir, strict = false, only }) {
  const problems = [];
  const { entries, legacyIds } = pageFlows(siteDir);
  const checked = [];
  const orders = new Map();
  for (const e of entries) {
    if (only && e.id !== only) continue;
    checked.push(e.id);
    for (const msg of e.problems) problems.push({ id: e.id, msg });
    if (!e.flow) continue;
    for (const msg of checkFlowSources(e.flow, repoDir)) problems.push({ id: e.id, msg });
    // A step that cites the same file and names as another step of the flow adds nothing to trace.
    const seen = new Set();
    e.flow.stages.forEach((st, i) => {
      const key = `${st.path}|${[...st.symbols].sort().join(',')}`;
      if (seen.has(key)) problems.push({ id: e.id, msg: `stages[${i}]: cites the same file and names as an earlier step` });
      seen.add(key);
    });
  }
  if (!only) {
    for (const e of entries) {
      if (!e.flow) continue;
      if (orders.has(e.flow.order)) problems.push({ id: e.id, msg: `order: ${e.flow.order} is also used by "${orders.get(e.flow.order)}"` });
      orders.set(e.flow.order, e.id);
    }
    if (strict) for (const id of legacyIds) problems.push({ id, msg: 'is an older illustration that was not checked against the code' });
  } else if (!checked.length) problems.push({ id: only, msg: 'no flow file with this id' });
  return { problems, checked, legacy: legacyIds };
}
