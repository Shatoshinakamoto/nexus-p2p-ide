/**
 * File: site/tools/lib/gen.mjs
 * Purpose: Generators for the documentation site. A page writes
 *            ```gen flow id=agent
 *            ```
 *          and the build puts the visual, file, constant, list of pages or list of documents there. The data comes from
 *          the repository, so a page cannot keep an old value.
 * Inputs:  source files and documents of this repository, the visuals (flows.mjs) and the example files of the site.
 * Outputs: HTML strings. This file writes nothing and opens no network connection.
 * Trust boundary: arguments come from page files reviewed in pull requests; they are still checked, because they select
 *          files to read and text that ends up on a public page.
 * Security controls:
 *   - CWE-22 / CWE-59: a file must match a fixed pattern and must be a plain file inside the repository.
 *   - CWE-79: everything read from a file is escaped before it enters HTML.
 *   - CWE-400: files over MAX_BYTES are refused; every scan is a single pass over the text.
 *   - CWE-754 (fail closed): a name that is not found stops the build.
 * Dependencies: Node.js built-in modules, lib/md.mjs, lib/pages.mjs, flows.mjs.
 */
import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { flowPanelHtml } from '../flows.mjs';
import { esc, escAttr, highlight, makeRenderer } from './md.mjs';
import { relUrl, statusBadge } from './pages.mjs';

/** Largest file a generator reads (CWE-400). */
export const MAX_BYTES = 2 * 1024 * 1024;

/** Source files a page may read constants from, and files it may show in full. */
const SOURCE_RE = /^(core\/src|app\/src|app\/src-tauri\/src|vscode-extension\/src)\/[A-Za-z0-9_/-]+\.(rs|ts|tsx)$/;
const SHOW_RE = /^(site\/examples\/files\/[a-z0-9_/-]+\.(py|mjs|js|sh|json|toml)|app\/src-tauri\/profile\/profile\.json|(core\/src|app\/src|app\/src-tauri\/src|vscode-extension\/src)\/[A-Za-z0-9_/-]+\.(rs|ts|tsx))$/;

/**
 * Reads one file of the repository after checking its name and kind.
 * @param {string} repoDir repository root
 * @param {string} file path in the repository
 * @param {RegExp} allow pattern the path must match
 * @returns {string} its text
 */
function readRepo(repoDir, file, allow) {
  // SECURITY: fixed folders, no "..", no links (CWE-22, CWE-59).
  if (!allow.test(file) || file.includes('..')) throw new Error(`gen: file not allowed: ${String(file).slice(0, 120)}`);
  const st = lstatSync(join(repoDir, file));
  if (!st.isFile() || st.size > MAX_BYTES) throw new Error(`gen: not a plain file of at most ${MAX_BYTES} bytes: ${file}`);
  return readFileSync(join(repoDir, file), 'utf8').replace(/\r\n/g, '\n');
}

/**
 * A named constant of a Rust or TypeScript file with the comment above it.
 * @param {string} src text of the file
 * @param {string} name the constant
 * @returns {{name: string, value: string, doc: string, line: number}|null}
 */
export function findConst(src, name) {
  const lines = src.split('\n');
  const re = new RegExp(`^\\s*(?:export )?(?:pub(?:\\([a-z]+\\))? )?(?:const|static) ${name}(?::[^=]+)?\\s*=`);
  const i = lines.findIndex((l) => re.test(l));
  if (i === -1) return null;
  let decl = lines[i];
  for (let j = i + 1; !decl.trimEnd().endsWith(';') && j < i + 20 && j < lines.length; j += 1) decl += ` ${lines[j].trim()}`;
  const doc = [];
  for (let j = i - 1; j >= 0 && /^\s*(\/\/[/!]?|\/?\*+\/?)/.test(lines[j]) && doc.length < 6; j -= 1) doc.unshift(lines[j].replace(/^\s*(\/\/[/!]?|\/?\*+\/?)\s?/, '').replace(/\*\/\s*$/, ''));
  return { name, value: decl.slice(decl.indexOf('=') + 1).trim().replace(/;.*$/, ''), doc: doc.join(' ').trim(), line: i + 1 };
}

/**
 * Makes the generator function that lib/md.mjs calls for ```gen blocks.
 * @param {object} ctx `repoDir`, `repoUrl`, `docs` (lib/docs.mjs), `docTitle`, `pages` (hand-written pages),
 *        `flows` (id -> flow), `shots` (list of screenshots), `credits` (shared table of the NEXUS projects) and `renderDocument` (path,
 *        page address -> HTML of a repository document)
 * @returns {(name: string, info: object, body: string, env: object) => string}
 */
export function makeGenerators(ctx) {
  const need = (cond, msg) => { if (!cond) throw new Error(`gen: ${msg}`); };
  const inlineMd = makeRenderer({ html: false, math: false });
  const inline = (s) => inlineMd.render(String(s || ''), { resolveLink: () => ({ href: '#' }), resolveImage: () => null }).replace(/^<p>|<\/p>\s*$/g, '');
  const srcLink = (f, line) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${f}${line ? `#L${line}` : ''}`)}"><code>${esc(f)}</code></a>`;
  const table = (head, rows) => `<div class="table-wrap"><table><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>\n`;

  const GENERATORS = {
    /** ```gen pages section=docs group="..." : cards of the pages of one group. */
    pages(info, _b, env) {
      const list = ctx.pages.filter((p) => p.section === info.section && !p.isIndex && (!info.group || p.group === info.group));
      need(list.length, `no pages in section ${info.section}, group ${info.group || 'any'}`);
      return `<div class="cards">${list.map((p) => `<a class="card" href="${escAttr(relUrl(env.pageUrl, p.url))}"><span class="card-title">${esc(p.title)}</span>` +
        `<span class="card-text">${esc(p.description)}</span>${statusBadge(p.status)}</a>`).join('')}</div>\n`;
    },
    /** ```gen flow id=agent : one visual of the Visuals page, with its steps and its links to the code. */
    flow(info) {
      const flow = ctx.flows.get(String(info.id || '')); need(flow, `no visual with the id ${String(info.id).slice(0, 60)}`);
      return `${flowPanelHtml(flow, '', ctx.repoUrl).replace('<h2>. ', '<h3>').replace('</h2>', '</h3>')}\n`;
    },
    /** ```gen consts names=A,B file=core/src/x.rs : constants with their values and the comment above them. */
    consts(info) {
      const src = readRepo(ctx.repoDir, String(info.file || ''), SOURCE_RE); const names = String(info.names || '').split(',').map((s) => s.trim());
      return table(['Limit in the code', 'Value', 'Meaning (comment in the source)'], names.map((n) => {
        need(/^[A-Z][A-Z0-9_]{1,60}$/.test(n), `bad constant name ${n.slice(0, 60)}`);
        const c = findConst(src, n); need(c, `constant ${n} not found in ${info.file}`);
        return `<tr><td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${info.file}#L${c.line}`)}"><code>${esc(n)}</code></a></td><td><code>${esc(c.value)}</code></td><td>${inline(c.doc)}</td></tr>`;
      }));
    },
    /** ```gen source path=site/examples/files/x.py [from=1 to=20] [lang=python] : a real file of the repository. */
    source(info) {
      const path = String(info.path || '');
      // SECURITY: only example files and source code can be shown, never a key, an environment file or a link (CWE-22, CWE-200).
      const lines = readRepo(ctx.repoDir, path, SHOW_RE).replace(/\n$/, '').split('\n');
      const from = Number(info.from || 1); const to = Number(info.to || lines.length);
      need(Number.isInteger(from) && Number.isInteger(to) && from >= 1 && from <= to && to <= lines.length, `bad line range for ${path}`);
      const lang = info.lang || path.split('.').pop(); const name = path.split('/').pop();
      return `<div class="code" data-lang="${escAttr(lang)}" data-title="${escAttr(name)}"><div class="code-title">${esc(name)}</div>` +
        `<button class="copy" type="button" data-copy aria-label="Copy code">Copy</button><pre><code class="hljs">${highlight(lines.slice(from - 1, to).join('\n'), lang)}</code></pre></div>` +
        `<p class="src-note">This is the file ${srcLink(path, info.from ? from : 0)}${info.from ? `, lines ${from} to ${to}` : ''}, read when the site is built.</p>\n`;
    },
    /** ```gen shots : every screenshot with its caption. */
    shots(_i, _b, env) {
      return `<div class="shot-grid">\n${ctx.shots.map((s) => `  <figure class="shot-card"><a href="${env.root}screenshots/${escAttr(s.file)}"><img src="${env.root}screenshots/${escAttr(s.file)}" alt="${escAttr(s.alt)}" loading="lazy"></a>` +
        `<figcaption class="shot-body"><h3>${esc(s.title)}</h3><p>${esc(s.desc)}</p></figcaption></figure>`).join('\n')}\n</div>\n`;
    },
    /** ```gen credits : the shared table of the NEXUS projects, their licences and their credits pages. */
    credits(_i, _b, env) { return `${ctx.credits(env.root)}\n`; },
    /** ```gen document path=CREDITS.md : a whole document of the repository without its title, so the page never falls behind it. */
    document(info, _b, env) {
      const path = String(info.path || ''); need(ctx.docs.has(path), `document is not on the site: ${path.slice(0, 120)}`);
      return `${ctx.renderDocument(path, env.pageUrl)}\n`;
    },
    /** ```gen docs group=features : links to the documents of one group of the Reference section. */
    docs(info, _b, env) {
      const list = [...ctx.docs].filter(([, d]) => d.group === info.group); need(list.length, `no documents in the group ${String(info.group).slice(0, 40)}`);
      return `<ul class="page-list">${list.map(([f, d]) => `<li><a href="${escAttr(relUrl(env.pageUrl, d.url))}">${esc(ctx.docTitle(f))}</a> <span class="muted"><code>${esc(f)}</code></span></li>`).join('')}</ul>\n`;
    },
  };

  return (name, info, body, env) => {
    // SECURITY: only the generators above can be named, not a property of Object (CWE-1321).
    need(Object.hasOwn(GENERATORS, name), `unknown generator "${String(name).slice(0, 40)}"`);
    return GENERATORS[name](info, body, env);
  };
}
