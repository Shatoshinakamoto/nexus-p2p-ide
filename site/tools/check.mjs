#!/usr/bin/env node
/**
 * File: site/tools/check.mjs
 * Purpose: Validates internal links, image paths, and strict CSP compliance (zero inline scripts/styles)
 *          across the generated NEXUS P2P IDE Vercel site. It also checks the links to the
 *          other NEXUS sites against tools/ecosystem.json (this site keeps the pages it
 *          promises, links only to pages the other sites promise, never links to a private
 *          repository) and that vercel.json still sends the strict Content-Security-Policy.
 *          It also runs the Visuals page rules (flows.mjs): every flow file is well formed and every source file
 *          and name it cites is in this repository; the rules for the hand-written pages and a check that every
 *          diagram was drawn (both lib/page-checks.mjs); and a last look at the finished pages for keys, private
 *          addresses and local paths (lib/scrub.mjs).
 * Inputs:  the built files under site/, the page sources and the repository files they name (read only). Nothing is
 *          fetched from the network. Needs `npm ci --ignore-scripts` in site/tools once.
 * Security: read only; the header assertions keep a later edit from quietly loosening the
 *          policy the pages are written for (CWE-693, CWE-1021).
 * Exit codes: 0 no problem; 1 at least one problem.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkEcosystem } from './ecosystem.mjs';
import { checkFlows } from './flows.mjs';
import { checkPages, diagramProblems } from './lib/page-checks.mjs';
import { scrubText } from './lib/scrub.mjs';

const SITE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const htmlFiles = [];

function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (name === 'tools' || name === 'content' || name === 'node_modules' || name === '.vercel') continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p);
    else if (name.endsWith('.html')) htmlFiles.push(p);
  }
}

walk(SITE_DIR);
let errors = 0;
let checkedLinks = 0;

for (const file of htmlFiles) {
  const html = readFileSync(file, 'utf8');
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
    console.error(`CSP error: inline <script> in ${file}`);
    errors += 1;
  }
  if (/\son[a-z]+\s*=/i.test(html) || /\sstyle\s*=/i.test(html)) {
    console.error(`CSP error: inline event handler or style attribute in ${file}`);
    errors += 1;
  }
  for (const m of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    const target = m[1];
    if (/^(?:https?:|mailto:|#)/.test(target)) continue;
    const clean = target.split('#')[0].split('?')[0];
    if (!clean) continue;
    let resolved = resolve(dirname(file), clean);
    checkedLinks += 1;
    // A link to a folder is served as that folder's index.html.
    if (existsSync(resolved) && statSync(resolved).isDirectory()) resolved = join(resolved, 'index.html');
    if (!existsSync(resolved)) {
      console.error(`Broken link/asset in ${file}: ${target} -> ${resolved}`);
      errors += 1;
    }
  }
}

// Search index: every entry opens a page that exists, at a heading that exists.
{
  const file = join(SITE_DIR, 'assets', 'search-index.json');
  const list = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : [];
  if (!list.length) { console.error('Search: assets/search-index.json is missing or empty (run the site build)'); errors += 1; }
  for (const e of list) {
    const [page, id] = e.u.split('#');
    if (!existsSync(join(SITE_DIR, page)) || (id && !readFileSync(join(SITE_DIR, page), 'utf8').includes(`id="${id}"`))) { console.error(`Search: entry opens nothing: ${e.u}`); errors += 1; }
  }
}

// SECURITY: nothing that looks like a key, a private address, a personal path or an e-mail address may stand in a
// finished page, whatever source it came from (CWE-200, CWE-532). The scrubber must find nothing left to change.
for (const file of htmlFiles) {
  const html = readFileSync(file, 'utf8');
  if (scrubText(html) !== html) { console.error(`Privacy: ${file} holds text that must not be published`); errors += 1; }
}

// Hand-written pages: every button name, command, link, visual and document they name must exist (page-checks.mjs).
for (const p of checkPages({ siteDir: SITE_DIR, repoDir: resolve(SITE_DIR, '..') }).problems) {
  console.error(`Page ${p.file}: ${p.msg}`);
  errors += 1;
}
// A diagram that could not be drawn shows its source text on the page, so it counts as a fault.
for (const p of diagramProblems(SITE_DIR)) {
  console.error(`Diagram ${p.file}: ${p.msg}`);
  errors += 1;
}

// Links to the other NEXUS sites follow the shared manifest. SECURITY: a bad manifest throws and stops the check.
const eco = checkEcosystem(SITE_DIR, 'ide');
for (const p of eco.problems) {
  console.error(`Ecosystem: ${p.file}: ${p.msg}`);
  errors += 1;
}

// Visuals page: a flow may only cite code that exists. SECURITY: the page must not describe code that is not there
// (CWE-1104, NIST SA-11). FLOWS_STRICT also fails on an illustration that was never checked against the code. The
// last of the older ones was rewritten or removed on 2026-12-22, so it stays true.
const FLOWS_STRICT = true;
{
  const res = checkFlows({ siteDir: SITE_DIR, repoDir: resolve(SITE_DIR, '..'), strict: FLOWS_STRICT });
  for (const p of res.problems) {
    console.error(`Flow ${p.id}: ${p.msg}`);
    errors += 1;
  }
  // The built page must hold one section per flow, so a stale page cannot pass after a flow file changed.
  const page = join(SITE_DIR, 'visuals', 'index.html');
  const html = existsSync(page) ? readFileSync(page, 'utf8') : '';
  for (const id of [...res.checked, ...res.legacy]) {
    if (!html.includes(`data-viz-flow="${id}"`)) {
      console.error(`Flow ${id}: missing from visuals/index.html (run the site build)`);
      errors += 1;
    }
  }
}

// Response headers: the pages are written for `script-src 'self'; style-src 'self'; connect-src 'self'`.
{
  const vercel = JSON.parse(readFileSync(join(SITE_DIR, 'vercel.json'), 'utf8'));
  const base = (vercel.headers || []).find((h) => h.source === '/(.*)');
  const csp = base && (base.headers.find((h) => h.key === 'Content-Security-Policy') || {}).value;
  const fail = (msg) => { console.error(`Headers: vercel.json: ${msg}`); errors += 1; };
  if (!csp) fail('no Content-Security-Policy for /(.*)');
  else {
    const dir = (name) => (csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(`${name} `)) || '').slice(name.length + 1).split(/\s+/).filter(Boolean);
    // SECURITY: these assertions keep a later edit from quietly loosening the policy.
    if (dir('script-src').join(' ') !== "'self'") fail(`script-src must be 'self' only, found: ${dir('script-src').join(' ')}`);
    if (dir('style-src').join(' ') !== "'self'") fail(`style-src must be 'self' only, found: ${dir('style-src').join(' ')}`);
    // No page talks to another address: the search index comes from this site.
    if (dir('connect-src').join(' ') !== "'self'") fail(`connect-src must be 'self' only, found: ${dir('connect-src').join(' ')}`);
    if (!dir('frame-ancestors').includes("'none'")) fail("frame-ancestors must be 'none' for pages");
  }
  // SECURITY: a rule for a sub-folder may only be stricter. The diagram files have the one rule of their own: it allows
  // their built-in styles and no script or connection at all (CWE-693).
  for (const h of (vercel.headers || []).filter((x) => x !== base)) {
    const own = (h.headers.find((x) => x.key === 'Content-Security-Policy') || {}).value;
    if (own && !own.startsWith("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")) fail(`${h.source} loosens the Content-Security-Policy`);
    if (h.headers.some((x) => x.key === 'X-Frame-Options' && x.value !== 'DENY')) fail(`${h.source} allows framing`);
  }
}

if (errors > 0) {
  console.error(`FAILED: ${errors} problem(s) found`);
  process.exit(1);
}
console.log(`checked ${htmlFiles.length} pages, ${checkedLinks} internal links/assets: no problems`);
