/**
 * File: site/tools/lib/shell.mjs
 * Purpose: The frame around every page of the NEXUS P2P IDE site: header, menu, side bar, table of contents, page
 *          links, footer and search box. It uses the same markup as the other NEXUS sites, so the shared style sheet
 *          (assets/site.css) and page script (assets/site.js) fit.
 * Inputs:  a page object from build.mjs and the side bar groups of its section.
 * Outputs: one HTML string. This file writes nothing.
 * Security controls:
 *   - CWE-79: every title, address and description is escaped here.
 *   - Content-Security-Policy: no inline script, no inline style and no event handler, so the pages work under
 *     `script-src 'self'; style-src 'self'` (site/vercel.json, asserted by check.mjs).
 *   - CWE-1022: links to other sites carry rel="noopener noreferrer".
 * Dependencies: lib/md.mjs (escaping), ecosystem.mjs (links to the other NEXUS sites).
 */
import { ecoBar, ecoFooter } from '../ecosystem.mjs';
import { esc, escAttr } from './md.mjs';

/** The menu. `match` is the section of a page. */
export const NAV = Object.freeze([
  { title: 'Docs', url: 'docs/index.html', match: 'docs' },
  { title: 'Tutorials', url: 'tutorials/index.html', match: 'tutorials' },
  { title: 'Examples', url: 'examples/index.html', match: 'examples' },
  { title: 'Visuals', url: 'visuals/index.html', match: 'visuals' },
  { title: 'Screenshots', url: 'gallery/index.html', match: 'gallery' },
  { title: 'Reference', url: 'reference/index.html', match: 'reference' },
  { title: 'Roadmap', url: 'roadmap/index.html', match: 'roadmap' },
  { title: 'Credits', url: 'credits/index.html', match: 'credits' },
]);

const ICON = {
  search: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  theme: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg>',
  menu: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
};

/** Relative path from a page to the site root. */
export function rootOf(url) {
  return '../'.repeat(url.split('/').length - 1);
}

/**
 * The side bar of a section.
 * @param {{title: string, open?: boolean, url?: string, items?: {title: string, url: string}[]}[]} groups
 * @param {string} current address of the page
 * @param {string} root path to the site root
 * @returns {string} HTML, empty when the section has no side bar
 */
function sidebar(groups, current, root) {
  if (!groups || !groups.length) return '';
  const link = (i) => `<a${i.side ? ' class="side-link"' : ''} href="${escAttr(root + i.url)}"${i.url === current ? ' aria-current="page"' : ''}>${esc(i.title)}</a>`;
  return `<nav class="side" id="side" aria-label="Section">${groups.map((g) => (g.items
    ? `<details class="side-group"${g.open || g.items.some((i) => i.url === current) ? ' open' : ''}><summary>${esc(g.title)} <span class="count">${g.items.length}</span></summary><ul>${g.items.map((i) => `<li>${link(i)}</li>`).join('')}</ul></details>`
    : link({ ...g, side: true }))).join('\n')}</nav>`;
}

/** The list "On this page", when a page has at least two headings. */
function toc(entries) {
  const list = (entries || []).filter((e) => e.level === 2 || e.level === 3);
  if (list.length < 2) return '';
  return `<nav class="toc" aria-label="On this page"><p class="toc-title">On this page</p><ul>${list.map((e) => `<li class="toc-l${e.level}"><a href="#${escAttr(e.id)}">${esc(e.text)}</a></li>`).join('')}</ul></nav>`;
}

/**
 * Put every table that is not already inside a `.table-wrap` into one, so that a wide table scrolls sideways inside its
 * own box on a phone.
 * @param {string} html a rendered page body
 * @returns {string} the same body with bare tables wrapped
 */
export function wrapTables(html) {
  return html.replace(/(<div class="table-wrap">\s*)?<table\b[\s\S]*?<\/table>/g, (m, pre) => (pre ? m : `<div class="table-wrap">${m}</div>`));
}

/**
 * Builds one page.
 * @param {object} site `repo` (address), `eco` (shared list of sites), `ecoId`, `description`, `commit`, `date`
 * @param {object} page `url`, `title`, `description`, `section`, `layout` (doc or wide), `html`, `toc`, `crumbs`,
 *        `prev`, `next`, `source`, `editSource`, `scripts`
 * @param {object[]} groups side bar of the section
 * @returns {string} the whole HTML document
 */
export function renderPage(site, page, groups) {
  const root = rootOf(page.url);
  const logo = `<img src="${root}assets/logo.png" alt="" class="logo-mark" width="28" height="28">`;
  const nav = NAV.map((n) => `<a href="${root}${n.url}"${page.section === n.match ? ' aria-current="true"' : ''}>${esc(n.title)}</a>`).join('');
  const layout = page.layout === 'wide' ? 'wide' : 'doc';
  const side = layout === 'wide' ? '' : sidebar(groups, page.url, root);
  const tocHtml = layout === 'doc' && page.showToc !== false ? toc(page.toc) : '';
  const scripts = [...new Set(['assets/site.js', ...(page.scripts || [])])].map((s) => `<script type="module" src="${escAttr(root + s)}"></script>`).join('\n');
  const crumbs = (page.crumbs || []).map((c) => (c.url ? `<a href="${escAttr(root + c.url)}">${esc(c.title)}</a>` : `<span>${esc(c.title)}</span>`)).join('<span class="sep">/</span>');
  const pagerLink = (p, cls, word) => (p ? `<a class="${cls}" href="${escAttr(root + p.url)}"><span>${word}</span>${esc(p.title)}</a>` : '<span></span>');
  const pager = page.prev || page.next ? `<nav class="pager" aria-label="Previous and next page">${pagerLink(page.prev, 'pager-prev', 'Previous')}${pagerLink(page.next, 'pager-next', 'Next')}</nav>` : '';
  const file = (p) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${site.repo}/blob/main/${p}`)}"><code>${esc(p)}</code></a>`;
  const source = page.source ? `<p class="page-source">This is the document ${file(page.source)} of the repository.</p>`
    : (page.editSource ? `<p class="page-source">Found a mistake? The text of this page is ${file(page.editSource)}.</p>` : '');
  const title = page.url === 'index.html' ? `NEXUS P2P IDE: ${page.title}` : `${page.title} · NEXUS P2P IDE`;
  const description = page.description || site.description;
  return `<!doctype html>
<html lang="en" data-theme="dark" data-layout="${layout}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${escAttr(description)}">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#0b0f17">
<meta property="og:title" content="${escAttr(page.title)}">
<meta property="og:description" content="${escAttr(description)}">
<meta property="og:type" content="website">
<link rel="icon" href="${root}favicon.png" type="image/png">
<link rel="icon" href="${root}favicon.ico" sizes="any">
<link rel="stylesheet" href="${root}assets/site.css">
<link rel="stylesheet" href="${root}assets/ide-extra.css">
<script src="${root}assets/theme.js"></script>
</head>
<body data-root="${root}" data-section="${escAttr(page.section || '')}"${side ? '' : ' data-noside'}${tocHtml ? '' : ' data-notoc'}>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <div class="top-in">
    <a class="brand" href="${root}index.html">${logo}<span class="brand-name">NEXUS <span>P2P IDE</span></span></a>
    <button class="icon-btn nav-toggle" type="button" aria-expanded="false" aria-controls="primary" aria-label="Menu">${ICON.menu}</button>
    <nav class="primary" id="primary" aria-label="Primary">${nav}</nav>
    <div class="top-tools">
      <button class="search-btn" type="button" data-search-open aria-label="Search the site"><span class="search-ico">${ICON.search}</span><span class="search-txt">Search</span><kbd>/</kbd></button>
      <button class="icon-btn" type="button" data-theme-toggle aria-label="Switch between dark and light theme">${ICON.theme}</button>
      <a class="gh" rel="noopener noreferrer" href="${escAttr(site.repo)}">GitHub</a>
    </div>
  </div>
</header>
${ecoBar(site.eco, site.ecoId, root)}
<div class="shell">
${side}
<main id="main" class="main">
${side ? '<button class="btn side-toggle" type="button" aria-expanded="false" aria-controls="side">Pages in this section</button>' : ''}
${crumbs ? `<p class="crumbs">${crumbs}</p>` : ''}
<article class="content prose">
${wrapTables(page.html)}
</article>
${source}
${pager}
</main>
${tocHtml}
</div>
<footer class="foot">
  <div class="foot-in">
    <div class="foot-col"><p class="foot-brand">${logo} NEXUS P2P IDE</p>
      <p>A code editor for your own computer with AI agents that propose and never write by themselves. Made with Rust, Tauri, React and Monaco. Licence: Apache-2.0.</p>
      <p class="foot-meta">This site is static: no cookies, nothing loaded from other servers, a strict Content-Security-Policy. Built from commit <code>${esc(site.commit)}</code> of ${esc(site.date)}.</p></div>
    <div class="foot-col"><p class="foot-h">Learn</p><a href="${root}docs/index.html">Docs</a><a href="${root}tutorials/index.html">Tutorials</a><a href="${root}examples/index.html">Examples</a><a href="${root}visuals/index.html">Visuals</a><a href="${root}gallery/index.html">Screenshots</a></div>
    <div class="foot-col"><p class="foot-h">Project</p><a href="${root}reference/index.html">Repository documents</a><a href="${root}reference/changelog.html">Changelog</a><a href="${root}reference/security-log.html">Security log</a><a href="${root}roadmap/index.html">Roadmap</a><a href="${root}credits/index.html">Credits and licences</a><a rel="noopener noreferrer" href="${escAttr(site.repo)}">Source on GitHub</a></div>
    ${ecoFooter(site.eco, site.ecoId)}
  </div>
</footer>
<dialog class="search-dialog" id="search-dialog" aria-label="Search">
  <form method="dialog" class="search-form"><input type="search" id="search-input" placeholder="Search guides, features, commands…" autocomplete="off" spellcheck="false" aria-label="Search text"><button class="btn btn-small" type="submit">Close</button></form>
  <div class="search-results" id="search-results" role="listbox" aria-label="Results"></div>
  <p class="search-hint">Type at least two letters. Enter opens the first result. The search runs in your browser on an index of this site.</p>
</dialog>
${scripts}
</body>
</html>
`;
}
