/**
 * File: site/tools/lib/page-checks.mjs
 * Purpose: The rules for the hand-written pages of the documentation site (`site/content/**.page`) and for the drawn
 *          diagrams. The rules exist because earlier pages named commands, buttons and screenshots that were not what
 *          the page said. Used by check-pages.mjs (one page while writing), check.mjs (all pages) and pages.test.mjs.
 * Inputs:  the page files and the repository files they name. All read only.
 * Outputs: lists of problems. This file writes nothing.
 * Security controls:
 *   - CWE-1104 / NIST SP 800-53 SA-11 (honest claims): a guide needs an "honest" box, a button name must stand in the
 *     app's source, a command must be a script of this repository, and words that promise too much are refused.
 *   - CWE-200: a private repository may not be named, and only loopback or example addresses may appear.
 *   - CWE-798: a long random-looking value after "token", "key" or "Bearer" is refused; examples use placeholders.
 *   - CWE-117: text taken from a mark file is cut and cleaned before it is printed.
 *   - CWE-1333: the patterns have no nested repeats; pages are at most 128 KiB (lib/pages.mjs).
 * Dependencies: Node.js built-in modules, the modules of this folder, ecosystem.mjs, flows.mjs.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { hidePrivate } from '../ecosystem.mjs';
import { pageFlows } from '../flows.mjs';
import { documentMap } from './docs.mjs';
import { makeGenerators } from './gen.mjs';
import { loadPages, makePageRenderer } from './pages.mjs';

/** Pages without the plain-words and honest-status boxes: lists, pictures and tables, not guides. */
const NO_BOXES = new Set(['docs/index.page', 'tutorials/index.page', 'examples/index.page', 'gallery/index.page', 'credits/index.page']);

/** Words that promise more than a test can show, and other wording the pages avoid. */
const WORDING = [
  [/[—–]/, 'a long dash (use a comma, a full stop or brackets)'],
  [/\b(guarantee[sd]?|unbreakable|military-grade|bulletproof|state-of-the-art|cutting-edge|revolutionary|seamless(?:ly)?|blazing|world-class|game-?chang\w*|zero mocks|zero-trust|tamper-proof)\b/i, 'wording that promises too much'],
  [/\b(certified|compliant)\b/i, 'a compliance claim (needs a formal assessment)'],
  [/\b(?:HX|SHP|LTX|FQK|CSH|NBS|PRC-[A-Z])-\d+/, 'a plan row id in the text (put it in code marks or leave it out)'],
];

/** The prose of a page: code blocks, code words and link targets removed. */
const strip = (body) => body.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '').replace(/\]\([^)\s]*\)/g, ']');

/** Every file below a folder, without node_modules. */
function walk(dir, out = []) {
  for (const e of existsSync(dir) ? readdirSync(dir, { withFileTypes: true }) : []) {
    if (e.name === 'node_modules' || e.name === 'target' || e.name === 'dist') continue;
    if (e.isDirectory()) walk(join(dir, e.name), out);
    else if (e.isFile()) out.push(join(dir, e.name));
  }
  return out;
}

/**
 * Builds the test "does the app have a button, view or message with this text?" from the app's own source.
 * @param {string} repoDir repository root
 * @returns {(label: string) => boolean}
 */
export function labelTest(repoDir) {
  const files = [...walk(join(repoDir, 'app/src')), ...walk(join(repoDir, 'app/src-tauri/src')), ...walk(join(repoDir, 'core/src')), ...walk(join(repoDir, 'vscode-extension/src')), join(repoDir, 'vscode-extension/package.json')];
  const text = files.filter((f) => /\.(ts|tsx|rs|json)$/.test(f) && existsSync(f))
    .map((f) => readFileSync(f, 'utf8')).join('\n').replace(/&amp;/g, '&').replace(/&apos;|&#39;|\\'/g, "'").replace(/&quot;|\\"/g, '"').replace(/\s+/g, ' ');
  return (label) => label.trim().length > 1 && text.includes(label.trim().replace(/\s+/g, ' '));
}

/**
 * The npm scripts of the repository, by folder.
 * @param {string} repoDir repository root
 * @returns {Set<string>} script names of app/, vscode-extension/ and site/tools/
 */
export function npmScripts(repoDir) {
  const names = new Set();
  for (const f of ['app/package.json', 'vscode-extension/package.json', 'site/tools/package.json']) {
    for (const n of Object.keys(JSON.parse(readFileSync(join(repoDir, f), 'utf8')).scripts || {})) names.add(n);
  }
  return names;
}

/**
 * Problems in the text of one page.
 * @param {{file: string, body: string, meta: object}} page
 * @param {{repoDir: string, scripts: Set<string>}} known
 * @returns {string[]}
 */
export function textProblems(page, known) {
  const bad = []; const { body, meta, file } = page;
  const text = `${meta.title}\n${meta.description}\n${meta.status_note || ''}\n${strip(body)}`;
  for (const [re, why] of WORDING) { const m = re.exec(text); if (m) bad.push(`${why}: "${m[0]}"`); }
  if (hidePrivate(body) !== body) bad.push('names a private repository');
  if (!NO_BOXES.has(file)) {
    if (!/^:::plain/m.test(body)) bad.push('has no ":::plain" box (the subject in plain words)');
    if (!/^:::honest/m.test(body)) bad.push('has no ":::honest" box (what does not work or was not tried)');
    if (file.startsWith('docs/') && !meta.status) bad.push('has no status in its header');
    if (file.startsWith('docs/') && !body.includes('](repo:') && !/```gen (flow|consts|source)/.test(body)) bad.push('links to no source file');
  }
  // Addresses: only this computer, reserved example names and public web links.
  for (const m of body.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g)) {
    if (!/^(127\.0\.0\.1|0\.0\.0\.0|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+)$/.test(m[0])) bad.push(`network address ${m[0]} (use 127.0.0.1 or an example address)`);
  }
  // SECURITY: a value that looks like a real secret must not be published (CWE-798).
  const sec = /\b(?:token|secret|password|bearer|api[_-]?key)\b["']?\s*[:= ]\s*["']?([A-Za-z0-9+/_-]{32,})/i.exec(body);
  if (sec && !/PLACEHOLDER|EXAMPLE|PUT-A|YOUR/i.test(sec[1])) bad.push('holds a value that looks like a real token or key');
  // Commands: an npm script has to exist, and so does a script file that is started by name.
  const code = [...body.matchAll(/```[^\n]*\n([\s\S]*?)```/g)].map((m) => m[1]).join('\n') + '\n' + [...body.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]).join('\n');
  for (const line of code.split('\n')) {
    if (/^\s*#/.test(line)) continue;
    for (const m of line.matchAll(/\bnpm run ([a-z][A-Za-z0-9:_-]*)/g)) if (!known.scripts.has(m[1])) bad.push(`npm script does not exist: ${m[1]}`);
    for (const m of line.matchAll(/\b(?:node|python3|bash|sh)(?: -I)? ((?:\.\.?\/)*[A-Za-z0-9_][A-Za-z0-9_/.-]*\.(?:mjs|js|py|sh|ts))\b/g)) {
      const p = m[1].replace(/^(\.\.?\/)+/, '');
      if (!['', 'app/', 'core/', 'vscode-extension/', 'site/', 'site/examples/files/'].some((d) => existsSync(join(known.repoDir, d + p)))) bad.push(`script does not exist: ${m[1]}`);
    }
  }
  const words = strip(body).split(/\s+/).filter((w) => /[a-z]/i.test(w)).length;
  if (words > 2200) bad.push(`${words} words: split the page`);
  return [...new Set(bad)];
}

/**
 * Checks pages: text rules, then a full render, so links, visuals, documents, labels and generators are checked too.
 * @param {{siteDir: string, repoDir: string, only?: string}} opts `only` is a page such as "docs/missions"
 * @returns {{checked: string[], problems: {file: string, msg: string}[]}}
 */
export function checkPages({ siteDir, repoDir, only = '' }) {
  const { pages } = loadPages(join(siteDir, 'content'));
  const problems = []; const docs = documentMap(repoDir); const known = { repoDir, scripts: npmScripts(repoDir) };
  const byUrl = new Map(pages.map((p) => [p.url, p]));
  const flows = new Map(pageFlows(siteDir).flows.map((f) => [f.id, f]));
  // The build counts the real numbers; here only the names are checked.
  const facts = new Proxy({}, { get: () => 0, getOwnPropertyDescriptor: (_t, k) => (/^(flows\.count|docs\.count|shots\.count|tests\.(core|app|extension)|runs\.(total|pass|fail)|build\.(commit|date))$/.test(String(k)) ? { value: 0, configurable: true, enumerable: true } : undefined) });
  const docTitle = (src) => src;
  const render = makePageRenderer({ repoDir, repoUrl: 'https://github.com/x/y', docs, docTitle, facts, flows, hasLabel: labelTest(repoDir), diagrams: new Map(), byUrl, failedDiagrams: new Set(),
    gen: makeGenerators({ repoDir, repoUrl: 'https://github.com/x/y', docs, docTitle, pages, flows, shots: [], credits: () => '', renderDocument: () => '' }) });
  const list = pages.filter((p) => !only || p.file === `${only}.page`);
  if (only && !list.length) problems.push({ file: only, msg: 'no such page' });
  const docUrls = new Set([...docs.values()].map((d) => d.url));
  for (const p of list) {
    for (const msg of textProblems(p, known)) problems.push({ file: p.file, msg });
    try {
      const { html } = render(p);
      for (const m of html.matchAll(/(?:href|src)="([^"#?]+)([^"]*)"/g)) {
        if (/^(https?:|mailto:)/.test(m[1])) continue;
        const url = join(p.url, '..', m[1]);
        // A new diagram is drawn by the next build; check.mjs then looks for the picture itself.
        if (/^diagrams\/[0-9a-f]{16}-(light|dark)\.svg$/.test(url)) continue;
        if (/^(visuals|reference|roadmap)\/index\.html$/.test(url) || docUrls.has(url) || byUrl.has(url) || existsSync(join(siteDir, url))) continue;
        problems.push({ file: p.file, msg: `link to a page that does not exist: ${m[1]}` });
      }
    } catch (err) { problems.push({ file: p.file, msg: String(err.message).replace(/^[a-z-]+\/[a-z0-9-]+\.page: /, '') }); }
  }
  return { checked: list.map((p) => p.file), problems };
}

/**
 * Diagrams that could not be drawn. The builder leaves `diagrams/<hash>.failed` beside such a diagram and the page
 * then shows its source text, which is a fault on a public page.
 * @param {string} siteDir site folder
 * @returns {{file: string, msg: string}[]}
 */
export function diagramProblems(siteDir) {
  const dir = join(siteDir, 'diagrams');
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((n) => /^[0-9a-f]{16}\.failed$/.test(n)).sort().map((n) => {
    // SECURITY: two lines, control characters removed, 240 characters (CWE-117).
    const note = readFileSync(join(dir, n), 'utf8').split('\n').slice(0, 2).join(' | ').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 240);
    return { file: `diagrams/${n}`, msg: `this diagram could not be drawn and shows as raw text: ${note}` };
  });
}
