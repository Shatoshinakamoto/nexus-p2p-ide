/**
 * File: site/tools/lib/pages.mjs
 * Purpose: Loads the hand-written pages of the documentation site (`site/content/<section>/<id>.page`), checks their
 *          front matter and renders them. A page is Markdown with a small header, so its text can be reviewed and
 *          corrected without touching the builder.
 * Inputs:  site/content/<section>/_section.json (title and order of the groups), site/content/<section>/*.page, and
 *          a context from build.mjs (known documents, visuals, facts, labels of the app, generators).
 * Outputs: plain page objects and HTML strings. This file writes nothing.
 * Trust boundary: page files are reviewed in pull requests, but they end up on a public site, so they are treated as
 *          input: every header key, link scheme, path and fact name is checked and an unknown one stops the build.
 * Security controls:
 *   - CWE-79 (cross-site scripting): text goes through lib/md.mjs; titles and notes are escaped here.
 *   - CWE-22 / CWE-59 (path traversal, link following): page ids are allow-listed; a `repo:` link must be a clean
 *     relative path that exists in the repository.
 *   - CWE-601 (open redirect) and CWE-79: only https, mailto, `repo:`, `doc:` and relative links are accepted.
 *   - CWE-400 (resource use): at most MAX_PAGES pages of MAX_PAGE_BYTES each.
 *   - CWE-754 (fail closed): a wrong link, visual, document, label or fact name stops the build instead of shipping a broken page.
 * Dependencies: Node.js built-in modules and lib/md.mjs.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import { esc, escAttr, makeRenderer } from './md.mjs';

/** Most pages the loader accepts in one section (CWE-400). */
export const MAX_PAGES = 200;
/** Largest page file in bytes (CWE-400). */
export const MAX_PAGE_BYTES = 128 * 1024;

/** Sections that take their pages from `site/content/`. */
export const SECTIONS = Object.freeze(['docs', 'tutorials', 'examples', 'gallery', 'credits']);

/** Header keys a page may use; everything else is a typing mistake and stops the build. */
const META_KEYS = new Set(['title', 'description', 'group', 'order', 'status', 'status_note', 'ref', 'flow', 'tutorial', 'kicker', 'nav', 'keywords', 'toc', 'layout']);

/** What the status badge under a page title can say. The CSS classes are those of site.css. */
export const PAGE_STATUS = Object.freeze({
  tested: { label: 'built and tested', help: 'The code is on the main branch and tests or recorded runs cover the main parts.' },
  untested: { label: 'built, not tested everywhere', help: 'The code is on the main branch. The note says what was not tried.' },
  partial: { label: 'partly built', help: 'Some of it works. The note says what is missing.' },
  planned: { label: 'planned', help: 'Not built yet.' },
});

/**
 * Splits a page file into its header and its body.
 * @param {string} raw file text
 * @param {string} file name used in messages
 * @returns {{meta: Record<string,string>, body: string}}
 * @throws {Error} when the header is missing, not closed, or has an unknown or repeated key
 */
export function parsePage(raw, file) {
  const text = raw.replace(/\r\n/g, '\n');
  const end = text.startsWith('---\n') ? text.indexOf('\n---\n', 4) : -1;
  if (end === -1) throw new Error(`${file}: the page needs a header between two lines of ---`);
  const meta = {};
  for (const line of text.slice(4, end).split('\n')) {
    if (!line.trim()) continue;
    const i = line.indexOf(':');
    const key = i > 0 ? line.slice(0, i).trim() : '';
    if (!META_KEYS.has(key)) throw new Error(`${file}: unknown header line: ${line.slice(0, 80)}`);
    if (key in meta) throw new Error(`${file}: header key "${key}" appears twice`);
    meta[key] = line.slice(i + 1).trim();
  }
  for (const key of ['title', 'description']) if (!meta[key]) throw new Error(`${file}: header key "${key}" is missing`);
  if (meta.status && !PAGE_STATUS[meta.status]) throw new Error(`${file}: status "${meta.status}" is not one of ${Object.keys(PAGE_STATUS).join(', ')}`);
  if (meta.order && !/^\d{1,4}$/.test(meta.order)) throw new Error(`${file}: order must be a number`);
  return { meta, body: text.slice(end + 5) };
}

/**
 * Reads every page of every section.
 * @param {string} contentDir site/content
 * @returns {{pages: object[], sections: Map<string, {title: string, groups: string[]}>}} pages in reading order
 */
export function loadPages(contentDir) {
  const pages = []; const sections = new Map();
  for (const section of SECTIONS) {
    const dir = join(contentDir, section);
    if (!existsSync(dir)) continue;
    const cfg = JSON.parse(readFileSync(join(dir, '_section.json'), 'utf8'));
    if (typeof cfg.title !== 'string' || !Array.isArray(cfg.groups)) throw new Error(`${section}/_section.json: needs "title" and "groups"`);
    sections.set(section, cfg);
    const names = readdirSync(dir).filter((n) => n.endsWith('.page')).sort();
    if (names.length > MAX_PAGES) throw new Error(`${section}: more than ${MAX_PAGES} pages`);
    for (const name of names) {
      const file = `${section}/${name}`;
      // SECURITY: ids are allow-listed and links are not followed, so a page cannot be read from elsewhere (CWE-22, CWE-59).
      if (!/^[a-z0-9-]{1,64}\.page$/.test(name)) throw new Error(`${file}: page names use a-z, 0-9 and "-"`);
      const st = lstatSync(join(dir, name));
      if (!st.isFile() || st.size > MAX_PAGE_BYTES) throw new Error(`${file}: must be a plain file of at most ${MAX_PAGE_BYTES} bytes`);
      const { meta, body } = parsePage(readFileSync(join(dir, name), 'utf8'), file);
      const isIndex = name === 'index.page';
      const g = cfg.groups.indexOf(meta.group || '');
      if (!isIndex && g === -1) throw new Error(`${file}: group "${meta.group || ''}" is not in _section.json`);
      pages.push({
        file, section, body, meta, isIndex, url: `${section}/${name.replace(/\.page$/, '.html')}`,
        title: meta.title, description: meta.description, group: meta.group || '', kicker: meta.kicker || meta.group || '',
        status: meta.status || '', sort: isIndex ? -1 : g * 10000 + Number(meta.order || 5000),
      });
    }
  }
  pages.sort((a, b) => SECTIONS.indexOf(a.section) - SECTIONS.indexOf(b.section) || a.sort - b.sort || (a.title < b.title ? -1 : 1));
  return { pages, sections };
}

/** Relative address from one site page to another. */
export function relUrl(from, to) {
  return posix.relative(posix.dirname(from), to) || posix.basename(to);
}

/** The badge that says how far a feature is. */
export function statusBadge(key) {
  const s = PAGE_STATUS[key];
  return s ? `<span class="status status-${key}" title="${escAttr(s.help)}">${esc(s.label)}</span>` : '';
}

/**
 * Makes the function that renders one page.
 * @param {object} ctx
 * @param {string} ctx.repoDir repository root
 * @param {string} ctx.repoUrl address of the repository on GitHub
 * @param {Map<string,{url:string}>} ctx.docs repository document -> its page (lib/docs.mjs)
 * @param {(src:string)=>string} ctx.docTitle title of a repository document
 * @param {Map<string,{title:string}>} ctx.byUrl every hand-written page by address
 * @param {Record<string,string|number>} ctx.facts numbers a page may show as {{name}}
 * @param {Map<string,{title:string}>} ctx.flows the visuals by id (flows.mjs)
 * @param {(label:string)=>boolean} ctx.hasLabel tells whether the app's own source has this text on a button or view
 * @param {Function} ctx.gen generator for ```gen blocks (lib/gen.mjs)
 * @param {Map<string,string>} ctx.diagrams receives the source of every diagram (hash -> source)
 * @param {Set<string>} ctx.failedDiagrams hashes of diagrams that could not be drawn
 * @returns {(page:object)=>{html:string,toc:object[],scripts:string[]}}
 */
export function makePageRenderer(ctx) {
  const md = makeRenderer({ html: true, math: true });
  const inline = makeRenderer({ html: false, math: false });

  /** `{{name}}` becomes a counted number. An unknown name stops the build, so no page ships a made-up one. */
  const fill = (text, file) => text.replace(/\{\{([a-z][a-z0-9_.]{0,40})\}\}/g, (_m, k) => {
    if (!Object.hasOwn(ctx.facts, k)) throw new Error(`${file}: unknown fact {{${k}}}`);
    return String(ctx.facts[k]);
  });

  /**
   * `[[Accept and save]]` names a button, view or field of the app. The text must stand in the app's own source, so a
   * page cannot send a reader to a button that was renamed or never built. Code blocks keep their brackets.
   */
  const labels = (html, file) => html.split(/(<pre[\s\S]*?<\/pre>|<code[\s\S]*?<\/code>)/).map((part, i) => (i % 2 ? part : part.replace(/\[\[([^\[\]\n]{1,80})\]\]/g, (_m, t) => {
    const text = t.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
    if (!ctx.hasLabel(text)) throw new Error(`${file}: the app has no button or text "${text}"`);
    return `<b class="ui-label">${t}</b>`;
  }))).join('');

  const resolvers = (page) => {
    const root = '../'.repeat(page.url.split('/').length - 1);
    return {
      root, pageUrl: page.url,
      resolveLink(href) {
        if (!href || href.startsWith('#')) return { href: href || '#' };
        if (/^(https:|mailto:)/i.test(href)) return { href, external: true };
        const [path, frag = ''] = href.replace(/^(repo|doc):/, '').split('#');
        const tail = frag ? `#${frag}` : '';
        if (href.startsWith('repo:')) {
          // SECURITY: a clean relative path inside the repository only (CWE-22).
          if (!/^[A-Za-z0-9._][A-Za-z0-9._/-]*$/.test(path) || path.split('/').includes('..') || !existsSync(join(ctx.repoDir, path))) throw new Error(`${page.file}: repo: link to a missing path: ${path}`);
          const kind = statSync(join(ctx.repoDir, path)).isDirectory() ? 'tree' : 'blob';
          return { href: `${ctx.repoUrl}/${kind}/main/${path}${tail}`, external: true, source: true };
        }
        if (href.startsWith('doc:')) {
          if (!ctx.docs.has(path)) throw new Error(`${page.file}: doc: link to an unpublished document: ${path}`);
          return { href: relUrl(page.url, ctx.docs.get(path).url) + tail };
        }
        // SECURITY: no other scheme and no protocol-relative address is linked (CWE-79, CWE-601).
        if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('/')) throw new Error(`${page.file}: link not allowed: ${href.slice(0, 80)}`);
        return { href };
      },
      resolveImage(src) {
        if (/^[a-z][a-z0-9+.-]*:|^\//i.test(src)) throw new Error(`${page.file}: image must be a relative file of this site: ${src.slice(0, 80)}`);
        return src;
      },
    };
  };

  /** Status, visuals, documents and tutorial of a page, shown under its title. */
  const metaBox = (page) => {
    const m = page.meta; const links = [];
    const list = (v) => String(v || '').split(',').map((s) => s.trim()).filter(Boolean);
    const pill = (url, text, cls = '') => links.push(`<a class="pill${cls}" href="${escAttr(relUrl(page.url, url))}">${text}</a>`);
    for (const id of list(m.flow)) {
      const flow = ctx.flows.get(id);
      if (!flow) throw new Error(`${page.file}: visual not found: ${id}`);
      pill(`visuals/index.html#flow-${id}`, `See it step by step: ${esc(flow.title)}`, ' pill-lab');
    }
    for (const id of list(m.tutorial)) {
      const t = ctx.byUrl.get(`tutorials/${id}.html`);
      if (!t) throw new Error(`${page.file}: tutorial not found: ${id}`);
      pill(`tutorials/${id}.html`, `Follow along: ${esc(t.title)}`);
    }
    for (const src of list(m.ref)) {
      if (!ctx.docs.has(src)) throw new Error(`${page.file}: ref is not a published document: ${src}`);
      pill(ctx.docs.get(src).url, `Full document: ${esc(ctx.docTitle(src).replace(/\s*\([^()]{0,160}\)\s*$/, ''))}`);
    }
    if (!m.status && !links.length) return '';
    const note = m.status_note ? ` <span class="meta-note">${inline.render(m.status_note, { ...resolvers(page) }).replace(/^<p>|<\/p>\s*$/g, '')}</span>` : '';
    return `<div class="page-meta">${m.status ? `<p class="meta-status">${statusBadge(m.status)}${note}</p>` : ''}` +
      `${links.length ? `<p class="meta-links">${links.join('')}</p>` : ''}</div>\n`;
  };

  return (page) => {
    const env = { ...resolvers(page), gen: ctx.gen, failedDiagrams: ctx.failedDiagrams };
    let html = labels(md.render(fill(page.body, page.file), env), page.file);
    if ((html.match(/<h1[ >]/g) || []).length !== 1) throw new Error(`${page.file}: needs exactly one "# title" line`);
    html = html.replace('</h1>', `</h1>\n${metaBox(page)}`);
    for (const [h, c] of env.mermaid) ctx.diagrams.set(h, c);
    if (env.labScenes.length) throw new Error(`${page.file}: this site has no 3D labs; use a gen flow block`);
    return { html, toc: env.toc, scripts: /data-viz-flow=/.test(html) ? ['assets/ide-visuals.js'] : [], diagrams: [...env.mermaid.keys()] };
  };
}
