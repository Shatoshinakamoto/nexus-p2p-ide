/**
 * File: site/tools/lib/docs.mjs
 * Purpose: Decides which documents of this repository the public site shows under "Reference", where each one lands and
 *          how the links and pictures inside them are rewritten so that they work on the site.
 * Inputs:  the repository tree (read only).
 * Outputs: a map from repository document to site address, and per document the text, the link and the picture resolver
 *          that lib/md.mjs calls while it renders. This file writes nothing.
 * Trust boundary: the documents were written for people who work on the code; the site is public. This file is therefore
 *          an ALLOW-LIST: a document appears only when a rule below names its folder or its file. A link to any other
 *          file opens it on GitHub.
 * Security controls:
 *   - CWE-200 / CWE-532 (exposure of information): allow-list of folders and files; every text goes through
 *     lib/scrub.mjs (keys, local paths, private addresses, e-mail addresses) before it is rendered, and the page
 *     through hidePrivate() (ecosystem.mjs) before it is written.
 *   - CWE-22 / CWE-59 (path traversal, link following): folders are walked without following links; a link target is
 *     normalised and has to stay inside the repository.
 *   - CWE-79 / CWE-601: only http, https and mailto links survive; any other scheme becomes a dead link.
 *   - CWE-400: a document larger than MAX_DOC_BYTES is left out.
 * Dependencies: Node.js built-in modules, lib/scrub.mjs, ecosystem.mjs (the list of public repositories).
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import { PUBLIC_REPOS } from '../ecosystem.mjs';
import { scrubText } from './scrub.mjs';

/** Largest document shown on the site (CWE-400). The generated idea lists are far larger and are not shown. */
export const MAX_DOC_BYTES = 256 * 1024;

/** Groups of the Reference section in the order of the side bar. */
export const DOC_GROUPS = Object.freeze([
  { key: 'project', title: 'Project', blurb: 'Read me, user guide, changelog, security log, roadmap and credits.' },
  { key: 'features', title: 'Features', blurb: 'One document per feature: how it works, its threat model, how to use it and its limits.' },
  { key: 'commands', title: 'Commands', blurb: 'Scripts and commands for people who build and test the editor.' },
  { key: 'configuration', title: 'Configuration', blurb: 'Configuration files with every key and its effect on security.' },
  { key: 'files', title: 'Files and formats', blurb: 'File formats, lists of exceptions and other supporting files.' },
  { key: 'roadmap', title: 'Plans', blurb: 'Plans written by hand. A plan says what is wanted; the Roadmap page says what is built.' },
]);

/** Folders below docs/ of which every Markdown file is shown. */
const DOC_DIRS = ['features', 'commands', 'configuration', 'files'];

/** Documents in these folders that are about how the project is run, not about the editor. They stay on GitHub. */
const DOC_SKIP = new Set(['docs/features/project-memory-snapshot.md', 'docs/commands/sync-project-memory.md']);

/** Single documents: repository path -> [address without .html, group]. */
const DOC_FILES = new Map([
  ['README.md', ['reference/readme', 'project']],
  ['CREDITS.md', ['reference/credits', 'project']],
  ['docs/README.md', ['reference/document-index', 'project']],
  ['docs/user-guide.md', ['reference/user-guide', 'project']],
  ['docs/ROADMAP.md', ['reference/roadmap-checklist', 'project']],
  ['docs/CHANGELOG.md', ['reference/changelog', 'project']],
  ['docs/SECURITY-LOG.md', ['reference/security-log', 'project']],
  ['HistoryTest/README.md', ['reference/test-history-rules', 'project']],
  ['docs/roadmap/HYBRID-IDE-ADE-PLAN.md', ['reference/roadmap/hybrid-ide-ade-plan', 'roadmap']],
  ['docs/roadmap/SHEPRD-CONCEPTS-PLAN.md', ['reference/roadmap/sheprd-concepts-plan', 'roadmap']],
  ['docs/roadmap/COMMUNITY-SHARING-HUB.md', ['reference/roadmap/community-sharing-hub', 'roadmap']],
  ['docs/roadmap/NETWORK-BENCHMARK-SCORING.md', ['reference/roadmap/network-benchmark-scoring', 'roadmap']],
  ['docs/roadmap/LTX-CONCEPTS-PLAN.md', ['reference/roadmap/ltx-concepts-plan', 'roadmap']],
  ['docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md', ['reference/roadmap/focusqueue-kairos-concepts-plan', 'roadmap']],
  ['docs/roadmap/OMASHEET-CONCEPTS.md', ['reference/roadmap/omasheet-concepts', 'roadmap']],
]);

/**
 * Every document the site shows.
 * @param {string} repoDir repository root
 * @returns {Map<string, {url: string, group: string}>} for example "docs/features/missions.md" -> reference/features/missions.html
 * Security: links are not followed (CWE-59) and large files are left out (CWE-400).
 */
export function documentMap(repoDir) {
  const map = new Map();
  const add = (path, url, group) => { if (statSync(join(repoDir, path)).size <= MAX_DOC_BYTES) map.set(path, { url: `${url}.html`, group }); };
  for (const [path, [url, group]] of DOC_FILES) if (existsSync(join(repoDir, path))) add(path, url, group);
  for (const dir of DOC_DIRS) {
    for (const e of readdirSync(join(repoDir, 'docs', dir), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (e.isFile() && /^[A-Za-z0-9._-]+\.md$/.test(e.name) && !DOC_SKIP.has(`docs/${dir}/${e.name}`)) add(`docs/${dir}/${e.name}`, `reference/${dir}/${e.name.replace(/\.md$/, '').toLowerCase()}`, dir);
    }
  }
  return map;
}

/**
 * Takes the links to repositories of this project's owner that are not public out of a text: a reader could not open
 * them. The words of the link stay.
 * @param {string} text Markdown
 * @returns {string}
 * Security: the allow-list of public repositories is the shared one of all NEXUS sites (ecosystem.mjs, CWE-200).
 */
export function unlinkPrivate(text) {
  const url = 'https:\\/\\/github\\.com\\/shatoshinakamoto\\/([a-z0-9._-]{1,100})[^\\s<>()"\'|]{0,300}';
  const open = (repo) => PUBLIC_REPOS.has(repo.toLowerCase().replace(/\.git$/, ''));
  return text
    .replace(new RegExp(`\\[([^\\[\\]\\n]{1,300})\\]\\(${url}\\)`, 'gi'), (m, words, repo) => (open(repo) ? m : words))
    .replace(new RegExp(`<${url}>`, 'gi'), (m, repo) => (open(repo) ? m : 'not a public repository'))
    .replace(new RegExp(url, 'gi'), (m, repo) => (open(repo) ? m : 'a repository that is not public'));
}

/** Text of a document as the site may show it (CWE-200). */
export function readDocument(repoDir, path) {
  return unlinkPrivate(scrubText(readFileSync(join(repoDir, path), 'utf8')));
}

/** Title of a document: its first heading, without marks. */
export function documentTitle(text, path) {
  let fenced = false;
  for (const line of text.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) { fenced = !fenced; continue; }
    const m = fenced ? null : /^#\s+(.+?)\s*#*\s*$/.exec(line);
    if (m) return m[1].replace(/[`*]/g, '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').trim();
  }
  return posix.basename(path, '.md');
}

/**
 * Link and picture resolvers for one document.
 * @param {object} ctx `repoDir`, `repoUrl`, `docs` (documentMap), `screenshots` (file names in site/screenshots),
 *        `siteOrigin` (address of this site, optional)
 * @param {string} path the document
 * @param {string} url address of its page
 * @returns {{resolveLink: Function, resolveImage: Function}}
 */
export function documentResolvers(ctx, path, url) {
  const rel = (to) => posix.relative(posix.dirname(url), to) || posix.basename(to);
  return {
    resolveLink(href) {
      if (!href || href.startsWith('#')) return { href: href || '#' };
      // The README links to this very site; inside the site that becomes a relative link, so a preview stays in itself.
      const own = ctx.siteOrigin && (href === ctx.siteOrigin || href.startsWith(`${ctx.siteOrigin}/`)) ? /^\/?([a-z0-9/_.-]*)(#[A-Za-z0-9_-]+)?$/.exec(href.slice(ctx.siteOrigin.length)) : null;
      if (own && !own[1].split('/').includes('..')) return { href: rel(own[1] === '' || own[1].endsWith('/') ? `${own[1]}index.html` : own[1]) + (own[2] || '') };
      if (/^(https?:|mailto:)/i.test(href)) return { href, external: true };
      // SECURITY: no other scheme (for example javascript:) becomes a link (CWE-79, CWE-601).
      if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('//')) return { href: '#' };
      const [p, frag] = href.split('#'); const hash = frag ? `#${frag}` : '';
      const target = posix.normalize(posix.join(posix.dirname(path), p)).replace(/\/$/, '');
      const doc = ctx.docs.get(target) || ctx.docs.get(posix.join(target, 'README.md'));
      if (doc) return { href: rel(doc.url) + hash };
      const shot = /^docs\/images\/([a-z0-9-]+\.png)$/.exec(target);
      if (shot && ctx.screenshots.has(shot[1])) return { href: rel(`screenshots/${shot[1]}`) };
      // SECURITY: a target outside the repository, or one that is not there, is not linked (CWE-22).
      if (target.startsWith('..') || !existsSync(join(ctx.repoDir, target))) return { href: '#' };
      const kind = statSync(join(ctx.repoDir, target)).isDirectory() ? 'tree' : 'blob';
      return { href: `${ctx.repoUrl}/${kind}/main/${target}${hash}`, external: true, source: true };
    },
    /** Only the pictures of the list SHOTS (home.mjs) are on the site; the renderer prints the description of any other picture. */
    resolveImage(src) {
      const m = /(?:^|\/)images\/([a-z0-9-]+\.png)$/.exec(src);
      return m && ctx.screenshots.has(m[1]) ? rel(`screenshots/${m[1]}`) : null;
    },
  };
}
