#!/usr/bin/env node
/**
 * File: site/tools/build.mjs
 * Purpose: Builds the public documentation site of NEXUS P2P IDE as plain HTML files under site/. The sources are: the
 *          hand-written pages (site/content, lib/pages.mjs), the repository's own documents (lib/docs.mjs), the visuals
 *          (flows.mjs), the roadmap (roadmap.mjs) and the front page (home.mjs). It also writes the search index, the
 *          site map and the pictures of the diagrams (lib/mermaid.mjs).
 * Usage:   npm ci --ignore-scripts (once, in site/tools), then node site/tools/build.mjs
 * Inputs:  files of this repository only; `git` for the commit id and date. Nothing is fetched from the network.
 * Outputs: site/index.html, site/<section>/*.html, site/assets/search-index.json, site/sitemap.xml, site/diagrams/*.svg.
 * Security controls:
 *   - CWE-79: documents render with raw HTML switched off; titles and addresses are escaped (lib/md.mjs, lib/shell.mjs).
 *   - Content-Security-Policy: no inline script or style leaves this builder (asserted by check.mjs).
 *   - CWE-200: documents come from an allow-list and are scrubbed (lib/docs.mjs, lib/scrub.mjs); every page and the
 *     search index are written through hidePrivate() (ecosystem.mjs).
 *   - CWE-754 (fail closed): an unknown fact, a missing visual, a button name the app does not have or a broken link in
 *     a page stops the build. CWE-78: `git` is started without a shell and with fixed arguments.
 *   - CWE-73: old pages are deleted only below the page folders of this site, and only .html files.
 * Dependencies: the pinned packages in site/tools/package.json, at build time only.
 */
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ecoCredits, ecoTable, hidePrivate, loadEcosystem } from './ecosystem.mjs';
import { flowsPageHtml, pageFlows } from './flows.mjs';
import { countRuns, roadmapPageHtml } from './roadmap.mjs';
import { SHOTS, countNodeTests, countRustTests, homeHtml } from './home.mjs';
import { DOC_GROUPS, documentMap, documentResolvers, documentTitle, readDocument } from './lib/docs.mjs';
import { makeGenerators } from './lib/gen.mjs';
import { esc, escAttr, makeRenderer, slugify } from './lib/md.mjs';
import { failedDiagrams, renderDiagrams } from './lib/mermaid.mjs';
import { labelTest } from './lib/page-checks.mjs';
import { loadPages, makePageRenderer, relUrl } from './lib/pages.mjs';
import { renderPage, rootOf } from './lib/shell.mjs';

const SITE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_DIR = resolve(SITE_DIR, '..');
const REPO = 'https://github.com/Shatoshinakamoto/nexus-p2p-ide';
const SITE_ORIGIN = 'https://nexus-p2p-ide-docs.vercel.app';
const DIAGRAM_DIR = join(SITE_DIR, 'diagrams');

/** Runs git without a shell and accepts only an answer of the expected form (CWE-78, CWE-20). */
function git(args, form, fallback) {
  try {
    const out = execFileSync('git', args, { cwd: REPO_DIR, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
    return form.test(out) ? out : fallback;
  } catch { return fallback; }
}

/** What every page needs: addresses, the shared list of NEXUS sites and the commit the site is built from. */
const SITE = {
  repo: REPO, eco: loadEcosystem(), ecoId: 'ide',
  description: 'NEXUS P2P IDE is a code editor for your own computer. Its AI agents read your project and propose edits; you accept every change and allow every command.',
  commit: git(['rev-parse', '--short', 'HEAD'], /^[0-9a-f]{7,16}$/, 'unknown'),
  date: git(['log', '-1', '--format=%cs', 'HEAD'], /^\d{4}-\d{2}-\d{2}$/, 'unknown date'),
};

/** The visuals. SECURITY: a visual that fails validation stops the build (CWE-20, CWE-79); check.mjs checks its sources. */
const FLOWS_PAGE = pageFlows(SITE_DIR);
for (const e of FLOWS_PAGE.entries) {
  if (e.problems.length) { console.error(`flow ${e.id}: ${e.problems.join('; ')}`); process.exit(1); }
}
const FLOWS = new Map(FLOWS_PAGE.flows.map((f) => [f.id, f]));

// The pictures have one source, docs/images/ (app/tests/docs-shots.mjs writes it). The site gets a copy, so the two can
// not drift apart. SECURITY: the names come from the fixed list SHOTS; a link, a huge file or something that is not a
// PNG stops the build (CWE-59, CWE-400, CWE-434).
for (const s of SHOTS) {
  const from = join(REPO_DIR, 'docs/images', s.file); const to = join(SITE_DIR, 'screenshots', s.file);
  if (!existsSync(from)) throw new Error(`screenshot is missing: docs/images/${s.file}`);
  const st = lstatSync(from); const png = st.isFile() && st.size <= 2 * 1024 * 1024 ? readFileSync(from) : null;
  if (!png || png.subarray(0, 8).toString('latin1') !== '\x89PNG\r\n\x1a\n') throw new Error(`not a PNG file of at most 2 MiB: docs/images/${s.file}`);
  if (!existsSync(to) || !readFileSync(to).equals(png)) writeFileSync(to, png);
}

/** Every page: address, texts, HTML and where it belongs. */
const PAGES = [];
/** Side bar groups by section. */
const SIDEBARS = {};
/** Source of every diagram (hash -> source), filled while pages are rendered, and those that could not be drawn. */
const DIAGRAMS = new Map();
let FAILED = failedDiagrams(DIAGRAM_DIR);

const stripTags = (html) => String(html).replace(/<(svg|math)[\s\S]*?<\/\1>/g, ' ').replace(/<[^>]+>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
const link = (list) => list.forEach((p, i) => { if (i) { p.prev = list[i - 1]; list[i - 1].next = p; } });

/** Gives the h2 and h3 headings of a page that is written in code an id, and lists them. */
function withToc(html) {
  const toc = []; const seen = new Map();
  const out = html.replace(/<(h[23])(?: id="([^"]+)")?>([\s\S]*?)<\/\1>/g, (_m, tag, has, inner) => {
    const text = stripTags(inner); const id = has || slugify(text, seen);
    toc.push({ level: Number(tag[1]), id, text });
    return `<${tag} id="${escAttr(id)}">${inner}</${tag}>`;
  });
  return { html: out, toc };
}

/* ---- 1. repository documents (Reference) ------------------------------------------------------------------------ */
const DOCS = documentMap(REPO_DIR);
const TEXTS = new Map([...DOCS.keys()].map((p) => [p, readDocument(REPO_DIR, p)]));
const docTitle = (path) => documentTitle(TEXTS.get(path) || '', path);
const docContext = { repoDir: REPO_DIR, repoUrl: REPO, siteOrigin: SITE_ORIGIN, docs: DOCS, screenshots: new Set(SHOTS.map((s) => s.file)) };
// SECURITY: raw HTML in a document stays text (CWE-79). Math typesets only where it is valid, bare addresses become links.
const mdDoc = makeRenderer({ html: false, math: 'tolerant', linkify: true });
const groupTitle = new Map(DOC_GROUPS.map((g) => [g.key, g.title]));
const reference = [...DOCS].map(([path, d]) => ({
  url: d.url, section: 'reference', group: d.group, source: path, title: docTitle(path), keywords: path,
  crumbs: [{ title: 'Reference', url: 'reference/index.html' }, { title: groupTitle.get(d.group) }],
  render() {
    const env = { root: rootOf(d.url), failedDiagrams: FAILED, ...documentResolvers(docContext, path, d.url) };
    this.html = mdDoc.render(TEXTS.get(path), env); this.toc = env.toc; this.diagrams = [...env.mermaid.keys()];
    for (const [h, c] of env.mermaid) DIAGRAMS.set(h, c);
    const text = stripTags(this.html.replace(/<h1[\s\S]*?<\/h1>/, '').replace(/<figure class="diagram">[\s\S]*?<\/figure>/g, ' '));
    this.description = text.length > 180 ? `${text.slice(0, 178)}…` : text;
    return this;
  },
}.render()));
const byGroup = DOC_GROUPS.map((g) => ({ ...g, items: reference.filter((p) => p.group === g.key) })).filter((g) => g.items.length);
link(byGroup.flatMap((g) => g.items));
SIDEBARS.reference = [{ title: 'All documents', url: 'reference/index.html' }, ...byGroup.map((g) => ({ title: g.title, items: g.items.map((p) => ({ title: p.title, url: p.url })) }))];
PAGES.push({
  url: 'reference/index.html', section: 'reference', title: 'Documents of the repository', crumbs: [{ title: 'Reference' }],
  description: `${reference.length} documents of the NEXUS P2P IDE repository: features with their threat models, commands, configuration files, file formats and plans.`,
  ...withToc(`<h1>Documents of the repository</h1>
<p>These are ${reference.length} documents as they stand in the repository, written for people who work on the editor. If you want to use it, the <a href="../docs/index.html">guides</a> are the better start. Working notes and the very long generated idea lists are not shown here.</p>
${byGroup.map((g) => `<h2>${esc(g.title)}</h2>\n<p>${esc(g.blurb)}</p>\n<ul class="page-list">${g.items.map((p) => `<li><a href="${escAttr(relUrl('reference/index.html', p.url))}">${esc(p.title)}</a></li>`).join('')}</ul>`).join('\n')}`),
}, ...reference);

/* ---- 2. hand-written pages ---------------------------------------------------------------------------------------- */
const CONTENT = loadPages(join(SITE_DIR, 'content'));
const HAND = CONTENT.pages;
const RUNS = countRuns(readFileSync(join(REPO_DIR, 'HistoryTest/INDEX.csv'), 'utf8'));
/** Numbers a page may show as {{name}}. Each one is counted here, so none can go stale. */
const FACTS = {
  'flows.count': FLOWS.size, 'docs.count': reference.length, 'shots.count': SHOTS.length,
  'tests.core': countRustTests(REPO_DIR), 'tests.app': countNodeTests(join(REPO_DIR, 'app/tests')), 'tests.extension': countNodeTests(join(REPO_DIR, 'vscode-extension/tests')),
  'runs.total': RUNS.total, 'runs.pass': RUNS.pass, 'runs.fail': RUNS.fail, 'build.commit': SITE.commit, 'build.date': SITE.date,
};
const renderHand = makePageRenderer({
  repoDir: REPO_DIR, repoUrl: REPO, docs: DOCS, docTitle, facts: FACTS, flows: FLOWS, hasLabel: labelTest(REPO_DIR), diagrams: DIAGRAMS,
  byUrl: new Map(HAND.map((p) => [p.url, p])), get failedDiagrams() { return FAILED; },
  gen: makeGenerators({ repoDir: REPO_DIR, repoUrl: REPO, docs: DOCS, docTitle, pages: HAND, flows: FLOWS, shots: SHOTS, credits: (root) => ecoCredits(SITE.eco, SITE.ecoId, root),
    // A document inside a hand-written page: same renderer and links as in the Reference section, without its title.
    renderDocument(path, url) {
      const env = { root: rootOf(url), failedDiagrams: FAILED, ...documentResolvers(docContext, path, url) };
      return mdDoc.render(TEXTS.get(path), env).replace(/<h1[\s\S]*?<\/h1>/, '');
    },
  }),
});
for (const [section, cfg] of CONTENT.sections) {
  const list = HAND.filter((p) => p.section === section);
  const index = list.find((p) => p.isIndex);
  if (!index) throw new Error(`site/content/${section} needs an index.page`);
  const pages = list.map((p) => ({
    url: p.url, section, title: p.title, description: p.description, keywords: p.meta.keywords || '', layout: p.meta.layout || 'doc', showToc: p.meta.toc !== 'false',
    editSource: `site/content/${p.file}`, crumbs: p.isIndex ? [{ title: cfg.title }] : [{ title: cfg.title, url: index.url }, { title: p.group }],
    render() { Object.assign(this, renderHand(p)); return this; },
  }.render()));
  link(pages);
  if (cfg.groups.length) {
    SIDEBARS[section] = [{ title: 'Overview', url: index.url }, ...cfg.groups.map((g) => ({ title: g, open: true, items: list.filter((p) => !p.isIndex && p.group === g).map((p) => ({ title: p.meta.nav || p.title, url: p.url })) })).filter((g) => g.items.length)];
  }
  PAGES.push(...pages);
}

/* ---- 3. front page, visuals, roadmap -------------------------------------------------------------------------------- */
PAGES.push(
  {
    url: 'index.html', section: 'home', layout: 'wide', title: 'A code editor whose AI agents ask first', description: SITE.description,
    ...withToc(homeHtml({ tests: FACTS['tests.core'], runs: RUNS, flows: FLOWS.size, guides: HAND.filter((p) => !p.isIndex).length, eco: ecoTable(SITE.eco, SITE.ecoId, ''), repo: REPO })),
  },
  {
    url: 'visuals/index.html', section: 'visuals', layout: 'wide', title: 'Features step by step', scripts: ['assets/ide-visuals.js'],
    description: `${FLOWS.size} features of NEXUS P2P IDE, each drawn in four steps with links to the source code that does the work.`,
    html: `
<h1>Features step by step</h1>
<p>Each visual walks one feature of NEXUS P2P IDE in four steps. Pick a step in the diagram, or press <strong>Play the steps</strong>. Every step names the source file and the names in it that do the work, and links to that file.</p>
<div class="callout callout-note"><p class="callout-title">What a visual shows, and what it does not</p><p>A visual marked <strong>On by default</strong>, <strong>Off until you switch it on</strong>, <strong>Experimental</strong> or <strong>Partly built</strong> says how far the feature is. Every visual was written from the code and read against it a second time: the site build refuses one when a file or name it cites is not in the repository. No visual shows a measurement.</p></div>
${flowsPageHtml(FLOWS_PAGE.flows, REPO)}`,
  },
  {
    url: 'roadmap/index.html', section: 'roadmap', layout: 'wide', title: 'Roadmap',
    description: 'What is built, partly built and still open in NEXUS P2P IDE, read from the plan files of the repository when the site is built.',
    html: roadmapPageHtml(REPO_DIR, REPO),
  },
);

/* ---- 4. diagrams: every Mermaid block becomes two pictures. A browser starts only when one is new ------------------- */
{
  const res = await renderDiagrams(DIAGRAMS, DIAGRAM_DIR);
  FAILED = failedDiagrams(DIAGRAM_DIR);
  for (const f of res.failed) console.error(`diagram ${f.hash} could not be drawn: ${f.error}`);
  for (const p of PAGES) if (p.render && p.diagrams?.length) p.render();
  console.log(`diagrams: ${DIAGRAMS.size}, drawn now ${res.rendered}, failed ${res.failed.length}`);
}

/* ---- 5. write everything ---------------------------------------------------------------------------------------------- */
const LABEL = { docs: 'Docs', tutorials: 'Tutorial', examples: 'Example', visuals: 'Visual', gallery: 'Screenshots', reference: 'Reference', roadmap: 'Roadmap', credits: 'Credits' };
if (new Set(PAGES.map((p) => p.url)).size !== PAGES.length) throw new Error('two pages share one address');
const index = [];
for (const p of PAGES) {
  const out = join(SITE_DIR, p.url);
  mkdirSync(dirname(out), { recursive: true });
  // SECURITY: the name of a private repository never leaves the repository through a page (CWE-200).
  writeFileSync(out, hidePrivate(renderPage(SITE, p, SIDEBARS[p.section])), 'utf8');
  if (p.url === 'visuals/index.html') continue;
  index.push({ u: p.url, t: p.title, s: LABEL[p.section] || 'Page', h: (p.toc || []).map((e) => e.text).join(' ').slice(0, 600), d: (p.description || '').slice(0, 320), x: stripTags(p.html).slice(0, 2400), k: (p.keywords || '').slice(0, 300) });
}
// Each visual is a search result of its own, so a search for "keychain" opens the right one.
for (const f of FLOWS.values()) index.push({ u: `visuals/index.html#flow-${f.id}`, t: f.title, s: LABEL.visuals, h: f.stages.map((s) => s.title).join(' '), d: f.summary.slice(0, 320), x: f.stages.map((s) => s.body).join(' ').slice(0, 2400), k: f.id });
writeFileSync(join(SITE_DIR, 'assets', 'search-index.json'), hidePrivate(JSON.stringify(index)), 'utf8');

// Pages this builder wrote before and does not write any more are removed, so an old address cannot keep old text.
const keep = new Set(PAGES.map((p) => p.url));
for (const section of [...CONTENT.sections.keys(), 'reference', 'visuals', 'roadmap']) {
  for (const e of readdirSync(join(SITE_DIR, section), { withFileTypes: true, recursive: true })) {
    const rel = relative(SITE_DIR, join(e.parentPath, e.name)).split('\\').join('/');
    if (e.isFile() && rel.endsWith('.html') && !keep.has(rel)) { rmSync(join(SITE_DIR, rel)); console.log(`removed old page ${rel}`); }
  }
}
writeFileSync(join(SITE_DIR, 'sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${PAGES.map((p) => `  <url><loc>${SITE_ORIGIN}/${p.url.replace(/(^|\/)index\.html$/, '$1')}</loc></url>`).join('\n')}\n</urlset>\n`, 'utf8');
console.log(`built ${PAGES.length} pages, ${index.length} search entries, sitemap.xml`);
